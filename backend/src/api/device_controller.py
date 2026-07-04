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
