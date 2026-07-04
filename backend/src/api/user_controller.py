from flask import Blueprint, request, jsonify
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from src.models.user_model import UserModel

user_bp = Blueprint('users', __name__, url_prefix='/api/users')

@user_bp.route('/register', methods=['POST'])
def register():
    try:
        d = request.get_json()
        # Self-registration is always USER; role escalation must happen
        # out-of-band (e.g. an operator updating the DB directly), never
        # via a field the caller controls in a public register request.
        user = UserModel.register(d['name'], d['email'], d['password'], 'USER')
        return jsonify(user), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@user_bp.route('/login', methods=['POST'])
def login():
    try:
        d = request.get_json()
        if not d or 'email' not in d or 'password' not in d:
            return jsonify({'error': 'Email and password are required'}), 400
        user = UserModel.login(d['email'], d['password'])
        return jsonify(user), 200
    except ValueError as e:
        return jsonify({'error': str(e)}), 401
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@user_bp.route('', methods=['GET'])
def get_all():
    return jsonify(UserModel.get_all()), 200

@user_bp.route('/<int:uid>', methods=['GET'])
def get_one(uid):
    try:
        return jsonify(UserModel.get_by_id(uid)), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 404

@user_bp.route('/role/<role>', methods=['GET'])
def get_by_role(role):
    from src.database import execute_query
    users = execute_query("SELECT id,name,email,role,api_key,created_at FROM users WHERE role=%s", (role,))
    return jsonify(users), 200

@user_bp.route('/<int:uid>', methods=['PUT'])
def update(uid):
    try:
        return jsonify(UserModel.update(uid, request.get_json())), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@user_bp.route('/<int:uid>', methods=['DELETE'])
def delete(uid):
    try:
        UserModel.delete(uid)
        return jsonify({'message': 'User deleted successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400
