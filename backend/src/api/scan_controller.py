from flask import Blueprint, request, jsonify
import sys, os, threading
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.models.session_model import SessionModel
from src.models.device_model import DeviceModel
from src.services.scanner_service import run_scan, ENGINES

scan_bp = Blueprint('scans', __name__, url_prefix='/api/scans')

VALID_ENGINES = set(ENGINES.keys())  # {"ARP", "WIFI", "BLUETOOTH"}


def _do_scan(session_id, engines):
    """Background scan runner: executes real engines and upserts results."""
    def log_cb(level, engine, msg):
        SessionModel.add_log(session_id, msg, engine=engine, level=level)

    try:
        devices, errors = run_scan(engines, log_cb=log_cb)
        created = 0
        for dev in devices:
            _, was_new = DeviceModel.upsert(dev, session_id)
            created += 1 if was_new else 0

        status = 'COMPLETE' if devices or not errors else 'FAILED'
        SessionModel.update_status(session_id, status, devices_found=len(devices))
        if errors:
            SessionModel.add_log(
                session_id,
                f"Completed with {len(errors)} engine error(s): "
                + '; '.join(f"{e['engine']}: {e['reason']}" for e in errors),
                level='WARN'
            )
    except Exception as e:
        SessionModel.update_status(session_id, 'FAILED')
        SessionModel.add_log(session_id, f"Scan failed: {e}", level='ERROR')


@scan_bp.route('', methods=['POST'])
def start_scan():
    """
    Body: { "user_id": 1, "engines": ["ARP","WIFI","BLUETOOTH"], "scope_note": "..." }
    scope_note is a self-attested statement of authorization shown back in
    the UI/logs (e.g. "own home network, personal devices only"). The tool
    does not verify it - that responsibility sits with the operator - but
    requiring it keeps the authorization boundary visible instead of implicit.
    """
    try:
        d = request.get_json(force=True) or {}
        user_id = d.get('user_id')
        engines = [e.upper() for e in d.get('engines', ['ARP'])]
        scope_note = (d.get('scope_note') or '').strip()

        unknown = [e for e in engines if e not in VALID_ENGINES]
        if unknown:
            return jsonify({'error': f'Unknown engine(s): {unknown}. Valid: {sorted(VALID_ENGINES)}'}), 400
        if not scope_note:
            return jsonify({'error': 'scope_note is required: state what you are authorized to scan'}), 400

        session = SessionModel.create(user_id, engines, scope_note)
        t = threading.Thread(target=_do_scan, args=(session['id'], engines), daemon=True)
        t.start()
        return jsonify(session), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@scan_bp.route('', methods=['GET'])
def get_all():
    uid = request.args.get('user_id')
    return jsonify(SessionModel.get_all(uid)), 200


@scan_bp.route('/<int:sid>', methods=['GET'])
def get_one(sid):
    try:
        session = SessionModel.get_by_id(sid)
        devices = DeviceModel.get_all(session_id=sid)
        return jsonify({'session': session, 'devices': devices}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 404


@scan_bp.route('/<int:sid>/logs', methods=['GET'])
def get_logs(sid):
    limit = int(request.args.get('limit', 200))
    return jsonify(SessionModel.get_logs(sid, limit)), 200


@scan_bp.route('/<int:sid>', methods=['DELETE'])
def delete(sid):
    try:
        SessionModel.delete(sid)
        return jsonify({'message': 'Session deleted'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400
