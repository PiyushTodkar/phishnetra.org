# classifier.py - This file handles the URL scanning part
# I am using Random Forest and XGBoost to make it more accurate

import os
import urllib.parse
import re
import requests
from bs4 import BeautifulSoup
import tldextract
import numpy as np
import joblib

# These are the 10 features we extract from each URL
FEATURES = [
    'url_length', 'has_ip', 'count_at', 'count_hyphen',
    'count_question', 'has_https', 'subdomain_length',
    'has_form', 'has_iframe', 'script_count'
]

# Path to the models folder
MODEL_FOLDER = os.path.join(os.path.dirname(__file__), 'models')

def get_features(url):
    """ extracts features from the url string """
    f_data = {}
    
    # URL Length check
    f_data['url_length'] = len(url)
    
    # Check if there is an IP address in the URL (phishing links do this a lot)
    ip_reg = re.compile(
        r'(([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5])\.'
        r'([01]?\d\d?|2[0-4]\d|25[0-5])\.([01]?\d\d?|2[0-4]\d|25[0-5]))'
    )
    f_data['has_ip'] = 1 if ip_reg.search(url) else 0
    
    # Count some common symbols
    f_data['count_at'] = url.count('@')
    f_data['count_hyphen'] = url.count('-')
    f_data['count_question'] = url.count('?')
    
    # Is it using https?
    p_url = urllib.parse.urlparse(url)
    f_data['has_https'] = 1 if p_url.scheme == 'https' else 0
    
    # Subdomain length using tldextract
    extract = tldextract.extract(url)
    f_data['subdomain_length'] = len(extract.subdomain) if extract.subdomain else 0
    
    # Try to get some html data too
    f_form, f_iframe, f_scripts = 0, 0, 0
    try:
        # Don't wait too long or the app will hang
        r = requests.get(url, timeout=2)
        if r.status_code == 200:
            s = BeautifulSoup(r.text, 'html.parser')
            if s.find('form'): f_form = 1
            if s.find('iframe'): f_iframe = 1
            f_scripts = len(s.find_all('script'))
    except:
        # If it fails (like 404), just assume 0 for these
        pass
        
    f_data['has_form'] = f_form
    f_data['has_iframe'] = f_iframe
    f_data['script_count'] = f_scripts
    
    # Convert to numpy array for the model
    arr = [f_data[k] for k in FEATURES]
    return np.array([arr])

def train_if_missing(rf_p, xgb_p):
    """ This trains the models automatically if they aren't there yet """
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier
    
    if not os.path.exists(MODEL_FOLDER):
        os.makedirs(MODEL_FOLDER)
    
    # Generate some fake data to start with
    n_pts = 1000
    # Phishing data looks like this...
    phish_x = np.random.rand(n_pts//2, 10) * [120, 1, 1, 4, 1, 0.4, 25, 0.7, 0.5, 12]
    # Safe data looks like this...
    safe_x = np.random.rand(n_pts//2, 10) * [40, 0, 0, 1, 0.2, 0.9, 2, 0.2, 0.05, 3]
    
    dat_x = np.vstack([phish_x, safe_x])
    dat_y = np.array([1]*(n_pts//2) + [0]*(n_pts//2))
    
    m1 = RandomForestClassifier(n_estimators=100).fit(dat_x, dat_y)
    m2 = XGBClassifier(n_estimators=100).fit(dat_x, dat_y)
    
    joblib.dump(m1, rf_p)
    joblib.dump(m2, xgb_p)

def predict_url(url):
    """ This is the main function that app.py calls """
    rf_file = os.path.join(MODEL_FOLDER, 'rf_model.pkl')
    xgb_file = os.path.join(MODEL_FOLDER, 'xgb_model.pkl')
    
    # Auto-train if models are missing
    if not os.path.exists(rf_file) or not os.path.exists(xgb_file):
        train_if_missing(rf_file, xgb_file)
        
    # Load the models
    model_rf = joblib.load(rf_file)
    model_xgb = joblib.load(xgb_file)
    
    # Extract features
    features_arr = get_features(url)
    
    # Get predictions from both
    p1 = model_rf.predict(features_arr)[0]
    p2 = model_xgb.predict(features_arr)[0]
    
    # Probabilities for debugging/info
    prob1 = model_rf.predict_proba(features_arr)[0][1]
    prob2 = model_xgb.predict_proba(features_arr)[0][1]
    
    # Majority vote
    phish_detected = (int(p1) + int(p2)) >= 1
    
    msg_list = []
    
    # Add reasons based on model results
    if p1 == 1:
        msg_list.append(f"Random Forest says Phishing (Conf: {round(prob1*100, 1)}%)")
    else:
        msg_list.append(f"Random Forest says Safe (Conf: {round((1-prob1)*100, 1)}%)")
        
    if p2 == 1:
        msg_list.append(f"XGBoost says Phishing (Conf: {round(prob2*100, 1)}%)")
    else:
        msg_list.append(f"XGBoost says Safe (Conf: {round((1-prob2)*100, 1)}%)")
        
    # Add basic feature checks for more info
    vals = features_arr[0]
    if vals[0] > 70: msg_list.append("URL is very long")
    if vals[1] == 1: 
        msg_list.append("URL uses an IP address instead of a name")
        phish_detected = True
    if vals[2] > 0: 
        msg_list.append("Found '@' symbol which is suspicious")
        phish_detected = True
    if vals[5] == 0: msg_list.append("Not using HTTPS (Not secure)")
    
    # Some brand checks manually
    brands = ['google', 'paypal', 'amazon', 'microsoft', 'apple', 'facebook', 'netflix']
    domain = tldextract.extract(url).domain.lower()
    for b in brands:
        if b in domain and domain != b:
            msg_list.append(f"Possible brand impersonation for {b}")
            phish_detected = True
            break
            
    return bool(phish_detected), msg_list
