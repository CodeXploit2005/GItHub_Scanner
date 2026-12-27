"""
Web Dashboard for API Key Scanner (hardened)
============================================

A Flask-based web interface providing:
- Real-time scanning statistics
- Valid key visualization (masked by default)
- Search and filter capabilities
- Encrypted export functionality
- Live log streaming

Security model:
--------------
- DASHBOARD_TOKEN 环境变量设置访问令牌；未设置时进入"只读脱敏模式"，
  Key 永远脱敏显示、导出与 reveal 接口直接禁用。
- 令牌只通过 X-API-Token 请求头传递。不接受查询参数，避免令牌进访问日志。
- DASHBOARD_HOST 默认 127.0.0.1；仅在你理解风险时改为 0.0.0.0。
- /api/export 默认返回 Fernet 加密的 JSON（EXPORT_KEY 派生密钥，
  未设置 EXPORT_KEY 时从 DASHBOARD_TOKEN 派生），明文 key 不出网。
- 认证失败按 IP 限速，防暴力枚举。

Decrypt export:
--------------
    python -c "
    import base64,hashlib,sys
    from cryptography.fernet import Fernet
    secret=b'你的EXPORT_KEY或DASHBOARD_TOKEN'
    k=base64.urlsafe_b64encode(hashlib.pbkdf2_hmac('sha256',secret,b'github-api-scan/export/v1',200000))
    print(Fernet(k).decrypt(open(sys.argv[1],'rb').read()).decode())
    " export_xxx.bin
"""

import os
import io
import json
import base64
import hashlib
import hmac
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

from flask import Flask, render_template, jsonify, request, send_file
from flask_cors import CORS

from key_vault import vault

_APP_DIR = Path(__file__).resolve().parent
app = Flask(
    __name__,
    template_folder=str(_APP_DIR / "templates"),
    static_folder=str(_APP_DIR / "static"),
)

# CORS: 仍开放给本机前端调试；跨域读取 key 类接口受 token 保护
CORS(app)

# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

DASHBOARD_TOKEN = os.getenv("DASHBOARD_TOKEN", "").strip()
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1").strip()
EXPORT_KEY_SECRET = os.getenv("EXPORT_KEY", "").strip() or DASHBOARD_TOKEN

AUTH_ENABLED = bool(DASHBOARD_TOKEN)

# 认证失败限速：每 IP 60 秒内最多 10 次失败
_AUTH_FAIL_LIMIT = 10
_AUTH_FAIL_WINDOW = 60
_auth_failures = defaultdict(deque)

# Global state
stats_queue = None
current_stats = {
    'total_scanned': 0,
    'total_keys_found': 0,
    'valid_keys': 0,
    'invalid_keys': 0,
    'quota_exceeded': 0,
    'connection_errors': 0,
    'is_running': False,
    'current_keyword': '',
}

_EXPORT_SALT = b"github-api-scan/export/v1"
_EXPORT_ITERATIONS = 200_000


def _derive_export_key() -> bytes:
    """PBKDF2 派生导出加密密钥（EXPORT_KEY 优先，否则 DASHBOARD_TOKEN）"""
    derived = hashlib.pbkdf2_hmac(
        "sha256", EXPORT_KEY_SECRET.encode("utf-8"), _EXPORT_SALT, _EXPORT_ITERATIONS
    )
    return base64.urlsafe_b64encode(derived)


def _mask_key(api_key: str) -> str:
    """脱敏展示（vault 自动处理密文/明文两种存储形态）"""
    return vault.mask(api_key)


# ---------------------------------------------------------------------------
# 认证
# ---------------------------------------------------------------------------

def _client_ip() -> str:
    # 不信任 X-Forwarded-For。面板默认只绑本机，伪造该头不能换掉限速键。
    return request.remote_addr or "?"


def _auth_fail_limited(ip: str) -> bool:
    now = time.time()
    window = _auth_failures[ip]
    while window and now - window[0] > _AUTH_FAIL_WINDOW:
        window.popleft()
    return len(window) >= _AUTH_FAIL_LIMIT


def _record_auth_fail(ip: str):
    _auth_failures[ip].append(time.time())


def _auth_gate():
    """
    统一鉴权闸门。返回 None 表示通过；否则返回 (jsonify响应, 状态码)。

    - 未配置 DASHBOARD_TOKEN：受保护接口一律 403（功能禁用）
    - 失败次数超限：429（按 IP 限速）
    - 令牌错误/缺失：401（常量时间比对，不泄漏时序信息）
    """
    if not AUTH_ENABLED:
        return jsonify({'error': '未配置 DASHBOARD_TOKEN，该接口已禁用'}), 403

    supplied = request.headers.get("X-API-Token", "").strip()
    if not supplied:
        return jsonify({'error': '缺少令牌（请求头 X-API-Token）'}), 401

    if hmac.compare_digest(DASHBOARD_TOKEN.encode(), supplied.encode()):
        return None

    ip = _client_ip()
    if _auth_fail_limited(ip):
        return jsonify({'error': '认证失败次数过多，请稍后再试'}), 429
    _record_auth_fail(ip)
    return jsonify({'error': '令牌无效'}), 401


def check_auth() -> bool:
    """兼容判断：鉴权是否通过"""
    return _auth_gate() is None


@app.after_request
def _security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _run_sql(run_id_override=None):
    rid = (current_run_id if run_id_override is None else run_id_override) or ""
    rid = rid.strip()
    if not rid or rid == "all":
        return " WHERE 1=1", []
    return " WHERE run_id = ?", [rid]


def _format_run_scope(scope: str):
    raw = (scope or "").strip()
    if raw.startswith("repo:"):
        return "repo", raw[5:].strip()
    if raw.startswith("org:"):
        return "org", raw[4:].strip()
    if raw.startswith("local:"):
        path = raw[6:].strip()
        # Clean up temporary clone paths like ...\aikeyscan_repo_xxxx\RepoName
        m = re.search(r'aikeyscan_repo_[^\\/]+[\\/](.+)$', path)
        if m:
            return "repo", m.group(1).replace("\\", "/")
        name = os.path.basename(path.rstrip("\\/")) or path
        return "local", name
    return "scan", raw or "Unknown"


class DatabaseReader:
    """Read-only database access for dashboard"""

    def __init__(self, db_path='leaked_keys.db'):
        self.db_path = db_path

    def get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def get_runs(self, limit=50):
        """Return scan history runs with per-run key counts."""
        conn = self.get_connection()
        cursor = conn.cursor()
        counts_by_run = {}
        try:
            for row in cursor.execute(
                '''
                SELECT COALESCE(run_id, '') AS run_id,
                       COUNT(*) AS total_keys,
                       SUM(CASE WHEN COALESCE(NULLIF(disposition, ''), 'open') = 'open' THEN 1 ELSE 0 END) AS open_keys,
                       MAX(found_time) AS last_found
                FROM leaked_keys
                GROUP BY 1
                '''
            ).fetchall():
                counts_by_run[row['run_id']] = {
                    'total_keys': row['total_keys'] or 0,
                    'open_keys': row['open_keys'] or 0,
                    'last_found': row['last_found'] or '',
                }
        except sqlite3.OperationalError:
            pass

        runs = []
        seen_ids = set()
        try:
            for row in cursor.execute(
                '''
                SELECT id, scope, started_at, finished_at
                FROM scan_runs
                ORDER BY started_at DESC, rowid DESC
                LIMIT ?
                ''',
                (limit,),
            ).fetchall():
                rid = row['id']
                seen_ids.add(rid)
                kind, label = _format_run_scope(row['scope'] or '')
                c = counts_by_run.get(rid, {'total_keys': 0, 'open_keys': 0, 'last_found': ''})
                runs.append({
                    'id': rid,
                    'kind': kind,
                    'label': label,
                    'scope': row['scope'] or '',
                    'started_at': row['started_at'] or '',
                    'finished_at': row['finished_at'] or '',
                    'total_keys': c['total_keys'],
                    'open_keys': c['open_keys'],
                })
        except sqlite3.OperationalError:
            pass

        # Include any orphan run_ids present in leaked_keys but not in scan_runs
        for rid, c in counts_by_run.items():
            if rid and rid not in seen_ids:
                runs.append({
                    'id': rid,
                    'kind': 'scan',
                    'label': rid,
                    'scope': '',
                    'started_at': c['last_found'],
                    'finished_at': c['last_found'],
                    'total_keys': c['total_keys'],
                    'open_keys': c['open_keys'],
                })

        total_all = sum(v['total_keys'] for v in counts_by_run.values())
        conn.close()
        return {'runs': runs, 'total_all': total_all}

    def delete_run(self, run_id: str) -> bool:
        """Delete a scan run and its associated leaked_keys rows."""
        rid = (run_id or '').strip()
        if not rid:
            return False
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM leaked_keys WHERE run_id = ?', (rid,))
        cursor.execute('DELETE FROM scan_runs WHERE id = ?', (rid,))
        changed = cursor.rowcount
        conn.commit()
        conn.close()
        return changed > 0

    def get_stats(self, run_id=None):
        """Get overall statistics (optionally filtered to one run_id)"""
        conn = self.get_connection()
        cursor = conn.cursor()
        where, params = _run_sql(run_id)

        def _count(extra=""):
            return cursor.execute(
                f"SELECT COUNT(*) FROM leaked_keys{where}{extra}", params
            ).fetchone()[0]

        active_rid = (current_run_id if run_id is None else run_id) or ""
        active_rid = "" if active_rid.strip() == "all" else active_rid.strip()
        stats = {
            'total_keys': _count(),
            'valid_keys': _count(' AND status = "valid"'),
            'invalid_keys': _count(' AND status = "invalid"'),
            'quota_exceeded': _count(' AND status = "quota_exceeded"'),
            'run_id': active_rid,
            'dispositions': {
                'open': 0,
                'notified': 0,
                'rotated': 0,
                'false_positive': 0,
            },
        }

        try:
            cursor.execute(
                f'''
                SELECT COALESCE(NULLIF(disposition, ''), 'open') AS disposition, COUNT(*) AS count
                FROM leaked_keys{where}
                GROUP BY 1
                ''',
                params,
            )
            for row in cursor.fetchall():
                name = row['disposition'] if isinstance(row, sqlite3.Row) else row[0]
                count = row['count'] if isinstance(row, sqlite3.Row) else row[1]
                if name in stats['dispositions']:
                    stats['dispositions'][name] = count
        except sqlite3.OperationalError:
            pass

        cursor.execute(
            f'''
            SELECT platform, COUNT(*) as count
            FROM leaked_keys{where}
            GROUP BY platform
            ORDER BY count DESC
            LIMIT 10
            ''',
            params,
        )
        stats['top_platforms'] = [dict(row) for row in cursor.fetchall()]

        conn.close()
        return stats

    def get_keys(self, status=None, platform=None, limit=100, offset=0, search=None,
                 reveal: bool = False, run_id=None):
        """Get keys with filtering. api_key 默认脱敏，仅显式 reveal 且通过鉴权时返回明文"""
        conn = self.get_connection()
        cursor = conn.cursor()

        where, params = _run_sql(run_id)
        query = f'SELECT * FROM leaked_keys{where}'

        if status:
            query += ' AND status = ?'
            params.append(status)

        if platform:
            query += ' AND platform = ?'
            params.append(platform)

        if search:
            # 明文搜索：对哈希/密文库无法 LIKE，改为按指纹精确匹配或模糊匹配来源
            params.append(vault.hash_key(search))
            query += ' AND (key_hash = ? OR source_url LIKE ?)'
            params.append(f'%{search}%')

        query += ' ORDER BY found_time DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])

        cursor.execute(query, params)
        keys = []
        for row in cursor.fetchall():
            item = dict(row)
            stored = item.get('api_key', '') or ''
            item['api_key'] = vault.decrypt(stored) if reveal else _mask_key(stored)
            keys.append(item)

        # Get total count
        count_query = query.split('ORDER BY')[0].replace('SELECT *', 'SELECT COUNT(*)')
        cursor.execute(count_query, params[:-2])
        total = cursor.fetchone()[0]

        conn.close()
        return {'keys': keys, 'total': total}

    def get_platforms(self, run_id=None):
        """Get list of platforms"""
        conn = self.get_connection()
        cursor = conn.cursor()
        where, params = _run_sql(run_id)
        cursor.execute(
            f'SELECT DISTINCT platform FROM leaked_keys{where} ORDER BY platform',
            params,
        )
        platforms = [row[0] for row in cursor.fetchall()]
        conn.close()
        return platforms


db_reader = DatabaseReader(os.getenv("DB_PATH", "leaked_keys.db"))
current_run_id = ""

# ---------------------------------------------------------------------------
# Web-triggered scan runner (local / repo / org)
# ---------------------------------------------------------------------------

_scan_lock = threading.Lock()
_scan_proc = None
_scan_state = {
    'running': False,
    'mode': '',
    'target': '',
    'exit_code': None,
    'started_at': None,
    'finished_at': None,
    'last_run_id': '',
    'logs': [],
}
_ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')


def _append_scan_log(line: str):
    clean = _ANSI_RE.sub('', line).rstrip('\r\n')
    if not clean:
        return
    with _scan_lock:
        _scan_state['logs'].append(clean)
        if len(_scan_state['logs']) > 120:
            _scan_state['logs'] = _scan_state['logs'][-120:]


def _rmtree_readonly(func, path, _exc_info):
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _run_subprocess_stream(cmd, env, cwd=None):
    global _scan_proc
    proc = subprocess.Popen(
        cmd,
        cwd=cwd or str(_APP_DIR),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding='utf-8',
        errors='replace',
        bufsize=1,
    )
    with _scan_lock:
        _scan_proc = proc

    if proc.stdout is not None:
        for line in proc.stdout:
            _append_scan_log(line)

    return proc.wait()


def _run_scan_worker(cmd, env, clone_repo=None, no_git_history=False, gh_token=''):
    global _scan_proc
    exit_code = -1
    tmpdir = None
    try:
        if clone_repo:
            tmpdir = tempfile.mkdtemp(prefix='aikeyscan_repo_')
            repo_name = clone_repo.split('/')[-1]
            clone_dir = os.path.join(tmpdir, repo_name)
            clone_url = f'https://github.com/{clone_repo}.git'

            git_cmd = ['git']
            if gh_token:
                basic = base64.b64encode(f'x-access-token:{gh_token}'.encode('utf-8')).decode('ascii')
                git_cmd.extend(['-c', f'http.extraHeader=AUTHORIZATION: basic {basic}'])
            git_cmd.append('clone')
            if no_git_history:
                git_cmd.extend(['--depth', '1'])
            git_cmd.extend([clone_url, clone_dir])

            _append_scan_log(f'[FAST CLONE] Cloning {clone_repo} ...')
            clone_env = env.copy()
            clone_env['GIT_TERMINAL_PROMPT'] = '0'
            clone_rc = _run_subprocess_stream(git_cmd, clone_env)
            if clone_rc != 0:
                _append_scan_log(f'[ERROR] git clone failed (exit code {clone_rc})')
                exit_code = clone_rc
                return

            _append_scan_log(f'[FAST SCAN] Scanning cloned repo locally...')
            cmd = list(cmd) + ['--scan-local', clone_dir]
            if no_git_history:
                cmd.append('--no-git-history')

        exit_code = _run_subprocess_stream(cmd, env)

        # Normalize scope for cloned GitHub repos & capture latest run_id
        latest_rid = ''
        try:
            conn = db_reader.get_connection()
            cur = conn.cursor()
            if clone_repo:
                cur.execute(
                    "UPDATE scan_runs SET scope = ? WHERE scope = ?",
                    (f'repo:{clone_repo}', f'local:{clone_dir}'),
                )
                conn.commit()
            row = cur.execute('SELECT id FROM scan_runs ORDER BY rowid DESC LIMIT 1').fetchone()
            if row:
                latest_rid = row['id']
            conn.close()
        except Exception:
            pass
    except Exception as exc:
        _append_scan_log(f'[ERROR] {exc}')
        latest_rid = ''
    finally:
        if tmpdir and os.path.isdir(tmpdir):
            shutil.rmtree(tmpdir, onerror=_rmtree_readonly)
        with _scan_lock:
            _scan_proc = None
            _scan_state['running'] = False
            _scan_state['exit_code'] = exit_code
            _scan_state['finished_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            if latest_rid:
                _scan_state['last_run_id'] = latest_rid
            current_stats['is_running'] = False


# ============================================================================
#                              Routes
# ============================================================================

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html')


@app.route('/api/runs')
def api_runs():
    """Return scan history runs."""
    try:
        return jsonify(db_reader.get_runs())
    except sqlite3.Error:
        return jsonify({'runs': [], 'total_all': 0})


@app.route('/api/runs/<run_id>', methods=['DELETE'])
def api_delete_run(run_id):
    """Delete a scan run and its findings (requires token)."""
    gate = _auth_gate()
    if gate:
        return gate
    ok = db_reader.delete_run(run_id)
    return jsonify({'ok': ok, 'run_id': run_id})


@app.route('/api/stats')
def api_stats():
    """Get current statistics (optionally filtered by run_id)"""
    run_id = request.args.get('run_id')
    try:
        db_stats = db_reader.get_stats(run_id=run_id)
    except sqlite3.Error:
        db_stats = {}
    db_stats.update(current_stats)
    db_stats['auth_enabled'] = AUTH_ENABLED
    return jsonify(db_stats)


@app.route('/api/keys')
def api_keys():
    """Get keys with filtering（默认脱敏；reveal=1 需令牌）"""
    status = request.args.get('status')
    platform = request.args.get('platform')
    run_id = request.args.get('run_id')
    limit = min(int(request.args.get('limit', 100)), 1000)
    offset = max(int(request.args.get('offset', 0)), 0)
    search = request.args.get('search')

    reveal = request.args.get('reveal') in ('1', 'true')
    if reveal:
        gate = _auth_gate()
        if gate:
            return gate

    result = db_reader.get_keys(status, platform, limit, offset, search, reveal=reveal, run_id=run_id)
    return jsonify(result)


@app.route('/api/findings')
def api_findings():
    """代理只读发现。永远不含明文 Key，忽略任何 reveal 参数。"""
    from findings_feed import build_document
    req_rid = request.args.get('run_id')
    if req_rid is not None:
        rid = None if req_rid.strip() in ('', 'all') else req_rid.strip()
    else:
        rid = (current_run_id or "").strip() or None
    return jsonify(build_document(db_reader.db_path, run_id=rid))


@app.route('/api/findings/reveal')
def api_findings_reveal():
    """Token-protected full key lookup for the local dashboard UI."""
    gate = _auth_gate()
    if gate:
        return gate
    run_id = request.args.get('run_id')
    limit = min(int(request.args.get('limit', 1000)), 1000)
    result = db_reader.get_keys(limit=limit, reveal=True, run_id=run_id)
    return jsonify(result)


@app.route('/api/findings/disposition', methods=['POST'])
def api_set_finding_disposition():
    """按指纹更新处置状态。请求体只使用 fingerprint 和 disposition，响应不带回密钥。"""
    gate = _auth_gate()
    if gate:
        return gate

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'error': '需要 JSON 对象'}), 400

    from database import Database
    from findings_feed import DISPOSITIONS

    fingerprint = payload.get('fingerprint') or ''
    disposition = (payload.get('disposition') or '').strip()
    if disposition not in DISPOSITIONS:
        return jsonify({'error': '处置状态无效'}), 400
    if not Database(db_reader.db_path).set_disposition(str(fingerprint), disposition):
        return jsonify({'error': '没有匹配的指纹，或指纹不是 64 位十六进制'}), 404
    return jsonify({
        'ok': True,
        'fingerprint': str(fingerprint).strip().lower(),
        'disposition': disposition,
    })


@app.route('/api/platforms')
def api_platforms():
    """Get list of platforms"""
    platforms = db_reader.get_platforms()
    return jsonify(platforms)


@app.route('/api/export')
def api_export():
    """
    Export keys.

    - 必须配置并通过令牌鉴权（未配置 DASHBOARD_TOKEN 时直接禁用）
    - 默认返回 Fernet 加密的 JSON（.bin），密钥由 EXPORT_KEY 或 DASHBOARD_TOKEN 派生
    - mask=1 时返回脱敏 JSON（无明文 key，可安全流转）
    """
    if not AUTH_ENABLED:
        return jsonify({'error': '未配置 DASHBOARD_TOKEN，导出功能已禁用'}), 403
    gate = _auth_gate()
    if gate:
        return gate

    status = request.args.get('status')
    platform = request.args.get('platform')
    mask_only = request.args.get('mask') in ('1', 'true')

    result = db_reader.get_keys(status, platform, limit=10000, reveal=not mask_only)

    payload = json.dumps(result['keys'], indent=2, ensure_ascii=False).encode('utf-8')
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if mask_only:
        return send_file(
            io.BytesIO(payload),
            as_attachment=True,
            download_name=f'export_masked_{stamp}.json',
            mimetype='application/json',
        )

    from cryptography.fernet import Fernet
    encrypted = Fernet(_derive_export_key()).encrypt(payload)
    return send_file(
        io.BytesIO(encrypted),
        as_attachment=True,
        download_name=f'export_{stamp}.bin',
        mimetype='application/octet-stream',
    )


@app.route('/api/stats/update', methods=['POST'])
def api_stats_update():
    """Update current stats (called by scanner; requires token)"""
    if not AUTH_ENABLED:
        return jsonify({'status': 'error', 'message': '未配置 DASHBOARD_TOKEN，推送接口已禁用'}), 403
    gate = _auth_gate()
    if gate:
        return gate

    global current_stats
    data = request.get_json(silent=True) or {}
    for key in current_stats:
        if key in data:
            current_stats[key] = data[key]
    return jsonify({'status': 'ok'})


@app.route('/api/scan/status')
def api_scan_status():
    """Return current web-triggered scan status and recent logs."""
    with _scan_lock:
        return jsonify({
            'running': _scan_state['running'],
            'mode': _scan_state['mode'],
            'target': _scan_state['target'],
            'exit_code': _scan_state['exit_code'],
            'started_at': _scan_state['started_at'],
            'finished_at': _scan_state['finished_at'],
            'last_run_id': _scan_state['last_run_id'],
            'logs': list(_scan_state['logs'][-60:]),
        })


@app.route('/api/scan/browse', methods=['POST'])
def api_scan_browse():
    """Open a native folder picker on localhost (requires token)."""
    gate = _auth_gate()
    if gate:
        return gate
    if DASHBOARD_HOST not in ('127.0.0.1', 'localhost'):
        return jsonify({'error': 'Folder picker is only available on localhost'}), 403
    if sys.platform != 'win32':
        return jsonify({'error': 'Native folder picker is only supported on Windows'}), 400

    ps_script = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$f = New-Object System.Windows.Forms.Form; "
        "$f.TopMost = $true; $f.StartPosition = 'CenterScreen'; "
        "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$d.Description = 'Select folder to scan'; "
        "if ($d.ShowDialog($f) -eq 'OK') { Write-Output $d.SelectedPath }"
    )
    try:
        res = subprocess.run(
            ['powershell', '-NoProfile', '-STA', '-Command', ps_script],
            capture_output=True,
            text=True,
            timeout=120,
        )
        chosen = (res.stdout or '').strip()
        return jsonify({'path': chosen})
    except Exception as exc:
        return jsonify({'error': str(exc)}), 500


@app.route('/api/scan/start', methods=['POST'])
def api_scan_start():
    """Start a local, repo, or org scan in the background (requires token)."""
    gate = _auth_gate()
    if gate:
        return gate

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'error': 'Invalid JSON payload'}), 400

    mode = (payload.get('mode') or 'local').strip().lower()
    target = (payload.get('target') or '').strip().strip('"').strip("'")
    no_git_history = bool(payload.get('no_git_history', False))
    github_token = (payload.get('github_token') or '').strip()

    if not target:
        return jsonify({'error': 'Target is required'}), 400

    cmd = [
        sys.executable,
        str(_APP_DIR / 'main_v2.2.py'),
        '--authorized',
        '--db',
        db_reader.db_path,
    ]

    clone_repo = None
    if mode == 'local':
        if not os.path.isdir(target):
            return jsonify({'error': f'Folder not found: {target}'}), 400
        cmd.extend(['--scan-local', target])
        if no_git_history:
            cmd.append('--no-git-history')
    elif mode == 'repo':
        # Accept full GitHub URLs like https://github.com/owner/repo.git as well as owner/repo
        m = re.match(r'^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$', target, re.I)
        if m:
            target = m.group(1)
        if not re.match(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$', target):
            return jsonify({'error': 'Repository must be in owner/name format'}), 400
        clone_repo = target
    elif mode == 'org':
        m = re.match(r'^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/?$', target, re.I)
        if m:
            target = m.group(1)
        if not re.match(r'^[A-Za-z0-9_.-]+$', target):
            return jsonify({'error': 'Invalid organization name'}), 400
        cmd.extend(['--target-org', target])
    else:
        return jsonify({'error': 'Invalid scan mode'}), 400

    env = os.environ.copy()
    env['PYTHONIOENCODING'] = 'utf-8'
    effective_gh_token = github_token or (os.environ.get('GITHUB_TOKENS', '').split(',')[0].strip())
    if github_token:
        env['GITHUB_TOKENS'] = github_token

    with _scan_lock:
        if _scan_state['running']:
            return jsonify({'error': 'A scan is already running'}), 409
        _scan_state['running'] = True
        _scan_state['mode'] = mode
        _scan_state['target'] = target
        _scan_state['exit_code'] = None
        _scan_state['started_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        _scan_state['finished_at'] = None
        _scan_state['logs'] = [f'[START] mode={mode} target={target}']
        current_stats['is_running'] = True

    worker = threading.Thread(
        target=_run_scan_worker,
        args=(cmd, env, clone_repo, no_git_history, effective_gh_token),
        daemon=True,
    )
    worker.start()
    return jsonify({'ok': True, 'mode': mode, 'target': target})


@app.route('/api/scan/stop', methods=['POST'])
def api_scan_stop():
    """Stop the currently running scan (requires token)."""
    gate = _auth_gate()
    if gate:
        return gate

    with _scan_lock:
        proc = _scan_proc
    if proc is None:
        return jsonify({'ok': True, 'message': 'No scan running'})

    try:
        proc.terminate()
        _append_scan_log('[STOP] Scan terminated by user')
    except Exception as exc:
        return jsonify({'error': str(exc)}), 500
    return jsonify({'ok': True})


def configure(db_path: str = "", run_id: str = None, host: str = None) -> str:
    """Point the panel at a database and optional run. Returns the bound run id."""
    global current_run_id, DASHBOARD_HOST
    if db_path:
        db_reader.db_path = db_path
    if host:
        DASHBOARD_HOST = host
    if run_id is None:
        return current_run_id
    current_run_id = (run_id or "").strip()
    return current_run_id


def serve(db_path: str = "", run_id: str = "", host: str = None, port: int = 5000,
          all_runs: bool = False) -> None:
    """Start the local findings page. Default run is the latest scan."""
    path = db_path or db_reader.db_path
    bound = ""
    if all_runs:
        configure(db_path=path, run_id="")
    elif run_id:
        bound = configure(db_path=path, run_id=run_id)
    else:
        from database import Database
        bound = Database(path).latest_run_id()
        configure(db_path=path, run_id=bound)
    bind_host = host or DASHBOARD_HOST
    if AUTH_ENABLED:
        print("Auth: ENABLED (DASHBOARD_TOKEN set)")
    else:
        print("Auth: read-only masked findings (set DASHBOARD_TOKEN to change rows)")
    if bound:
        print(f"Run: {bound}")
    else:
        print("Run: all findings")
    print(f"Access at: http://{bind_host}:{port}")
    run_server(host=bind_host, port=port)


def run_server(host=None, port=5000):
    """Run Flask server（默认仅监听本机回环地址）"""
    bind_host = host or DASHBOARD_HOST
    app.run(host=bind_host, port=port, debug=False, threaded=True)


if __name__ == '__main__':
    print("Starting Web Dashboard...")
    if AUTH_ENABLED:
        print(f"Auth: ENABLED (DASHBOARD_TOKEN set) | reveal/export 可用")
    else:
        print("Auth: DISABLED (未设置 DASHBOARD_TOKEN)")
        print("  - Key 仅脱敏显示，reveal / export / stats 推送已禁用")
        print("  - 设置环境变量 DASHBOARD_TOKEN 后重启以启用完整功能")
    if DASHBOARD_HOST not in ("127.0.0.1", "localhost"):
        print(f"⚠ 警告: 监听 {DASHBOARD_HOST} 会将面板暴露到网络，请确认已设置强令牌！")
    print(f"Access at: http://{DASHBOARD_HOST}:5000")
    run_server()
