import os
from datetime import datetime, timedelta
import secrets
from flask import Flask, request, jsonify, session, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder='sky', static_url_path='')
app.config['SECRET_KEY'] = 'your_secret_key_here'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///test1.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Remember me duration
app.permanent_session_lifetime = timedelta(days=30)

db = SQLAlchemy(app)

# --- Models ---
class Admin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

class ResetLink(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), nullable=False)
    token = db.Column(db.String(100), unique=True, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)

class Opportunity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey('admin.id'), nullable=False)
    name = db.Column(db.String(200), nullable=False)
    duration = db.Column(db.String(100), nullable=False)
    start_date = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    skills = db.Column(db.Text, nullable=False) # Comma separated
    category = db.Column(db.String(100), nullable=False)
    future_opportunities = db.Column(db.Text, nullable=False)
    max_applicants = db.Column(db.String(50), nullable=True)

with app.app_context():
    db.create_all()

# --- Routes ---
@app.route('/')
def index():
    return send_from_directory('sky', 'admin.html')

@app.route('/api/auth/signup', methods=['POST'])
def signup():
    data = request.json
    name = data.get('name')
    email = data.get('email')
    password = data.get('password')
    
    if not name or not email or not password:
        return jsonify({'error': 'Missing required fields'}), 400
        
    if Admin.query.filter_by(email=email).first():
        return jsonify({'error': 'Account with this email already exists'}), 409
        
    new_admin = Admin(
        full_name=name,
        email=email,
        password_hash=generate_password_hash(password)
    )
    db.session.add(new_admin)
    db.session.commit()
    
    return jsonify({'message': 'Account created successfully'})

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.json
    email = data.get('email')
    password = data.get('password')
    remember = data.get('remember', False)
    
    admin = Admin.query.filter_by(email=email).first()
    if not admin or not check_password_hash(admin.password_hash, password):
        return jsonify({'error': 'Invalid email or password'}), 401
        
    session['admin_id'] = admin.id
    session['admin_email'] = admin.email
    if remember:
        session.permanent = True
    else:
        session.permanent = False
        
    return jsonify({'message': 'Logged in successfully', 'email': admin.email})

@app.route('/api/auth/logout', methods=['POST'])
def logout():
    session.pop('admin_id', None)
    session.pop('admin_email', None)
    return jsonify({'message': 'Logged out successfully'})

@app.route('/api/auth/session', methods=['GET'])
def check_session():
    if 'admin_id' in session:
        return jsonify({'logged_in': True, 'email': session.get('admin_email')})
    return jsonify({'logged_in': False})

@app.route('/api/auth/forgot-password', methods=['POST'])
def forgot_password():
    data = request.json
    email = data.get('email')
    
    if email:
        admin = Admin.query.filter_by(email=email).first()
        if admin:
            token = secrets.token_urlsafe(32)
            expires_at = datetime.utcnow() + timedelta(hours=1)
            reset_link = ResetLink(email=email, token=token, expires_at=expires_at)
            db.session.add(reset_link)
            db.session.commit()
            print(f"Internal Log: Reset link generated for {email} - Token: {token}")
            
    # Always return success to protect privacy
    return jsonify({'message': 'Reset link sent to your email'})

@app.route('/api/opportunities', methods=['GET'])
def get_opportunities():
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    opportunities = Opportunity.query.filter_by(admin_id=session['admin_id']).all()
    result = []
    for opp in opportunities:
        result.append({
            'id': opp.id,
            'name': opp.name,
            'duration': opp.duration,
            'start_date': opp.start_date,
            'description': opp.description,
            'skills': opp.skills,
            'category': opp.category,
            'future_opportunities': opp.future_opportunities,
            'max_applicants': opp.max_applicants
        })
    return jsonify(result)

@app.route('/api/opportunities', methods=['POST'])
def create_opportunity():
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    data = request.json
    # Validate required fields
    required_fields = ['name', 'duration', 'start_date', 'description', 'skills', 'category', 'future_opportunities']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'Missing required field: {field}'}), 400
            
    new_opp = Opportunity(
        admin_id=session['admin_id'],
        name=data.get('name'),
        duration=data.get('duration'),
        start_date=data.get('start_date'),
        description=data.get('description'),
        skills=data.get('skills'),
        category=data.get('category'),
        future_opportunities=data.get('future_opportunities'),
        max_applicants=data.get('max_applicants', '')
    )
    db.session.add(new_opp)
    db.session.commit()
    
    return jsonify({'message': 'Opportunity created successfully', 'id': new_opp.id})

@app.route('/api/opportunities/<int:opp_id>', methods=['PUT'])
def edit_opportunity(opp_id):
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    opp = Opportunity.query.filter_by(id=opp_id, admin_id=session['admin_id']).first()
    if not opp:
        return jsonify({'error': 'Opportunity not found or unauthorized'}), 404
        
    data = request.json
    required_fields = ['name', 'duration', 'start_date', 'description', 'skills', 'category', 'future_opportunities']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'Missing required field: {field}'}), 400
            
    opp.name = data.get('name')
    opp.duration = data.get('duration')
    opp.start_date = data.get('start_date')
    opp.description = data.get('description')
    opp.skills = data.get('skills')
    opp.category = data.get('category')
    opp.future_opportunities = data.get('future_opportunities')
    opp.max_applicants = data.get('max_applicants', '')
    
    db.session.commit()
    return jsonify({'message': 'Opportunity updated successfully'})

@app.route('/api/opportunities/<int:opp_id>', methods=['DELETE'])
def delete_opportunity(opp_id):
    if 'admin_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
        
    opp = Opportunity.query.filter_by(id=opp_id, admin_id=session['admin_id']).first()
    if not opp:
        return jsonify({'error': 'Opportunity not found or unauthorized'}), 404
        
    db.session.delete(opp)
    db.session.commit()
    return jsonify({'message': 'Opportunity deleted successfully'})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
