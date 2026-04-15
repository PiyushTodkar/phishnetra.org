# app.py - Main Flask Application
# I am using Flask for the website part of PhishNetra

from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from database import verify_user, register_user, log_scan, get_user_history
from classifier import predict_url
import os

app = Flask(__name__)
# Generate a secret key for session management
app.secret_key = os.urandom(24)

@app.route('/')
def home():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        action = request.form.get('action')
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            return jsonify({'error': 'Please enter both username and password'}), 400
            
        if action == 'login':
            user = verify_user(username, password)
            if user:
                session['user_id'] = user['id']
                session['username'] = user['username']
                session['is_admin'] = user['is_admin']
                return jsonify({'success': True, 'redirect': url_for('dashboard')})
            else:
                return jsonify({'error': 'Invalid login credentials'}), 401
                
        elif action == 'register':
            # check if user exists first
            check = verify_user(username, password) 
            if check:
                return jsonify({'error': 'Username is already taken'}), 400
                
            if register_user(username, password):
                new_u = verify_user(username, password)
                session['user_id'] = new_u['id']
                session['username'] = new_u['username']
                session['is_admin'] = new_u['is_admin']
                return jsonify({'success': True, 'redirect': url_for('dashboard')})
            else:
                return jsonify({'error': 'Registration failed'}), 400
                
    return render_template('login.html')

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = verify_user(username, password)
        if user and user['username'] == 'admin':
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = True
            return jsonify({'success': True, 'redirect': url_for('admin_dashboard')})
        else:
            return jsonify({'error': 'Only the official admin account can enter here.'}), 401
            
    return render_template('admin_login.html')

@app.route('/admin/dashboard')
def admin_dashboard():
    if session.get('username') != 'admin':
        return redirect(url_for('admin_login'))
        
    from database import get_all_scans, get_all_users, get_blacklist
    scans = get_all_scans()
    users = get_all_users()
    blacklist = get_blacklist()
    return render_template('admin_dashboard.html', username=session['username'], scans=scans, users=users, blacklist=blacklist)

@app.route('/admin/training')
def admin_training():
    if session.get('username') != 'admin':
        return redirect(url_for('admin_login'))
    return render_template('admin_training.html', username=session['username'])

@app.route('/admin/blacklist', methods=['POST'])
def admin_blacklist():
    if session.get('username') != 'admin':
        return jsonify({'error': 'Not authorized'}), 401
        
    data = request.get_json()
    url = data.get('url')
    reason = data.get('reason', 'Administrator reported this site')
    
    if not url:
        return jsonify({'error': 'Please provide a URL'}), 400
        
    from database import add_to_blacklist
    if add_to_blacklist(url, reason):
        return jsonify({'success': True})
    return jsonify({'error': 'Database error while blacklisting'}), 500

@app.route('/admin/retrain', methods=['POST'])
def admin_retrain():
    if session.get('username') != 'admin':
        return jsonify({'error': 'Not authorized'}), 401
    
    try:
        # Delete models so they auto-train next time
        model_dir = os.path.join(os.path.dirname(__file__), 'models')
        rf_f = os.path.join(model_dir, 'rf_model.pkl')
        xgb_f = os.path.join(model_dir, 'xgb_model.pkl')
        
        if os.path.exists(rf_f): os.remove(rf_f)
        if os.path.exists(xgb_f): os.remove(xgb_f)
        
        # Trigger silent re-train
        predict_url("http://google.com")
        
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
        
    history = get_user_history(session['user_id'])
    return render_template('dashboard.html', username=session['username'], history=history)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/predict', methods=['POST'])
def predict():
    if 'user_id' not in session:
        return jsonify({'error': 'Need to login first'}), 401
        
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'No URL provided'}), 400
        
    url = data['url']
    
    try:
        from database import is_blacklisted, log_scan
        # 1. Check if it's already on our blacklist
        found_in_list = is_blacklisted(url)
        if found_in_list:
            log_scan(session['user_id'], url, True)
            return jsonify({
                'success': True,
                'url': url,
                'is_phishing': True,
                'is_blacklisted': True,
                'message': 'Warning: This URL is on our blacklist!',
                'reasons': [f"Blacklist entry: {found_in_list}"]
            })

        # 2. Run the Machine Learning analysis
        phish_result, factors = predict_url(url)
        
        # Save to database log
        log_scan(session['user_id'], url, phish_result)
        
        return jsonify({
            'success': True,
            'url': url,
            'is_phishing': phish_result,
            'is_blacklisted': False,
            'message': 'This looks like PHISHING!' if phish_result else 'URL looks safe.',
            'reasons': factors
        })
    except Exception as e:
        return jsonify({'error': 'Something went wrong while scanning'}), 500

if __name__ == '__main__':
    # Running the server
    app.run(debug=True, port=5000)