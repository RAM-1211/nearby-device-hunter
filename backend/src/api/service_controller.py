from flask import Blueprint, request, jsonify
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.models.service_model import ServiceModel
from src.models.device_model import DeviceModel
from src.services.scanner_service import scan_services_nmap, ScanError

service_bp = Blueprint('services', __name__, url_prefix='/api/services')


@service_bp.route('/device/<int:device_id>', methods=['GET'])
def get_device_services(device_id):
    return jsonify(ServiceModel.get_by_device(device_id)), 200


@service_bp.route('/device/<int:device_id>/scan', methods=['POST'])
def scan_device_services(device_id):
    """
    Actively runs `nmap -sV` against a single already-discovered device's
    IP address. This is an active scan (not passive) - kept as an explicit,
    single-target, opt-in action rather than something that runs automatically
    against every discovered host.
    """
    try:
        device = DeviceModel.get_by_id(device_id)
        if not device.get('ip_address'):
            return jsonify({'error': 'Device has no IP address to scan (non-IP protocol)'}), 400
        session_id = request.get_json(silent=True, force=True) or {}
        session_id = session_id.get('session_id')
        rows = scan_services_nmap(device['ip_address'])
        ServiceModel.bulk_insert(device_id, session_id, rows)
        return jsonify(rows), 200
    except ScanError as e:
        return jsonify({'error': f'{e.engine}: {e.reason}'}), 502
    except ValueError as e:
        return jsonify({'error': str(e)}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 400
