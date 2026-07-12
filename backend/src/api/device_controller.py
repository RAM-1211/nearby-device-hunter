from flask import Blueprint, request, jsonify
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.models.device_model import DeviceModel

device_bp = Blueprint('devices', __name__, url_prefix='/api/devices')


@device_bp.route('', methods=['GET'])
def get_all():
    protocol = request.args.get('protocol')
    session_id = request.args.get('session_id')
    return jsonify(DeviceModel.get_all(protocol=protocol, session_id=session_id)), 200


@device_bp.route('/stats', methods=['GET'])
def stats():
    return jsonify(DeviceModel.get_stats()), 200


@device_bp.route('/<int:did>', methods=['GET'])
def get_one(did):
    try:
        return jsonify(DeviceModel.get_by_id(did)), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 404


@device_bp.route('/protocol/<protocol>', methods=['GET'])
def get_by_protocol(protocol):
    return jsonify(DeviceModel.get_all(protocol=protocol.upper())), 200


@device_bp.route('/<int:did>', methods=['DELETE'])
def delete(did):
    try:
        DeviceModel.delete(did)
        return jsonify({'message': 'Device deleted'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@device_bp.route('/<int:did>/signal-history', methods=['GET'])
def signal_history(did):
    """RSSI readings over time for charting on the dashboard."""
    limit = int(request.args.get('limit', 200))
    return jsonify(DeviceModel.get_signal_history(did, limit=limit)), 200


@device_bp.route('/events', methods=['GET'])
def events():
    """Change/alert log: new devices, IP changes, etc."""
    limit = int(request.args.get('limit', 100))
    unacked = request.args.get('unacknowledged_only', 'false').lower() == 'true'
    return jsonify(DeviceModel.get_events(limit=limit, unacknowledged_only=unacked)), 200


@device_bp.route('/events/<int:eid>/acknowledge', methods=['POST'])
def acknowledge_event(eid):
    try:
        DeviceModel.acknowledge_event(eid)
        return jsonify({'message': 'Event acknowledged'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@device_bp.route('/events/<int:eid>/unacknowledge', methods=['POST'])
def unacknowledge_event(eid):
    try:
        DeviceModel.unacknowledge_event(eid)
        return jsonify({'message': 'Event unacknowledged'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400
