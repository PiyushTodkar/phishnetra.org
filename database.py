# database.py - All MySQL database operations for PhishNetra

import mysql.connector
from mysql.connector import Error

def get_db_connection():
    try:
        connection = mysql.connector.connect(
            host='localhost',
            database='phishnetra_db',
            user='root',
            password='1234'
        )
        if connection.is_connected():
            return connection
    except Error as e:
        print(f"Error while connecting to MySQL: {e}")
        return None

def verify_user(username, password):
    """
    Checks if a username and password match a user in the database.
    Returns the user dictionary if valid, None otherwise.
    """
    connection = get_db_connection()
    if not connection:
        return None
        
    try:
        cursor = connection.cursor(dictionary=True)
        
        query = "SELECT id, username, is_admin FROM users WHERE username = %s AND password_hash = %s"
        cursor.execute(query, (username, password))
        result = cursor.fetchone()
        
        return result
    except Error as e:
        print(f"Error verifying user: {e}")
        return None
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def register_user(username, password, is_admin=False):
    """
    Registers a new user. 
    """
    connection = get_db_connection()
    if not connection:
        return False
        
    try:
        cursor = connection.cursor()
        query = "INSERT INTO users (username, password_hash, is_admin) VALUES (%s, %s, %s)"
        cursor.execute(query, (username, password, 1 if is_admin else 0))
        connection.commit()
        return True
    except Error as e:
        print(f"Error registering user: {e}")
        return False
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def log_scan(user_id, url, is_phishing):
    """
    Logs a URL scan result to the database.
    """
    connection = get_db_connection()
    if not connection:
        return False
        
    try:
        cursor = connection.cursor()
        
        query_url = "SELECT url_id FROM url_registry WHERE url_string = %s"
        cursor.execute(query_url, (url,))
        url_result = cursor.fetchone()
        
        if url_result:
            url_id = url_result[0]
        else:
            insert_url = "INSERT INTO url_registry (url_string, status) VALUES (%s, %s)"
            cursor.execute(insert_url, (url, "Scanned"))
            url_id = cursor.lastrowid
            
        verdict = 'Phishing' if is_phishing else 'Safe'
        insert_scan = "INSERT INTO scan_history (user_id, url_id, verdict, confidence) VALUES (%s, %s, %s, %s)"
        cursor.execute(insert_scan, (user_id, url_id, verdict, 0.99))
        
        connection.commit()
        return True
    except Error as e:
        print(f"Error logging scan: {e}")
        return False
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def get_user_history(user_id):
    """
    Retrieves the scan history for a given user.
    """
    connection = get_db_connection()
    if not connection:
        return []
        
    try:
        cursor = connection.cursor(dictionary=True)
        query = """
            SELECT u.url_string as url, 
                   s.verdict, 
                   s.date as scan_date 
            FROM scan_history s
            JOIN url_registry u ON s.url_id = u.url_id
            WHERE s.user_id = %s 
            ORDER BY s.date DESC
        """
        cursor.execute(query, (user_id,))
        results = cursor.fetchall()
        
        for r in results:
            r['is_phishing'] = (r['verdict'] == 'Phishing')
        return results
    except Error as e:
        print(f"Error retrieving history: {e}")
        return []
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def get_all_scans():
    """Admin function to see everything."""
    connection = get_db_connection()
    if not connection: return []
    try:
        cursor = connection.cursor(dictionary=True)
        query = """
            SELECT us.username, ur.url_string as url, sh.verdict, sh.date, sh.confidence
            FROM scan_history sh
            JOIN users us ON sh.user_id = us.id
            JOIN url_registry ur ON sh.url_id = ur.url_id
            ORDER BY sh.date DESC
        """
        cursor.execute(query)
        return cursor.fetchall()
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def get_all_users():
    """Admin function to see all users."""
    connection = get_db_connection()
    if not connection: return []
    try:
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT id, username, is_admin, created_at FROM users")
        return cursor.fetchall()
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def is_blacklisted(url):
    """Checks if a URL is in the blacklist table."""
    connection = get_db_connection()
    if not connection: return None
    try:
        cursor = connection.cursor(dictionary=True)
        
        query = "SELECT reason FROM blacklist WHERE url_string = %s"
        cursor.execute(query, (url,))
        result = cursor.fetchone()
        return result['reason'] if result else None
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def add_to_blacklist(url, reason="Known malicious URL"):
    """Adds a URL to the blacklist."""
    connection = get_db_connection()
    if not connection: return False
    try:
        cursor = connection.cursor()
        query = "INSERT IGNORE INTO blacklist (url_string, reason) VALUES (%s, %s)"
        cursor.execute(query, (url, reason))
        connection.commit()
        return True
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()

def get_blacklist():
    """Retrieves all blacklisted URLs."""
    connection = get_db_connection()
    if not connection: return []
    try:
        cursor = connection.cursor(dictionary=True)
        
        cursor.execute("SELECT url_string as url, reason, added_at as created_at FROM blacklist ORDER BY added_at DESC")
        return cursor.fetchall()
    finally:
        if connection.is_connected():
            cursor.close()
            connection.close()
