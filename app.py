from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import os
import uuid
import re
from datetime import datetime
from flask import g

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))
app.config['UPLOAD_FOLDER'] = 'static/uploads'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}
DATABASE = 'evoting.db'

def get_db():
    """
    Connect to the application's configured database.
    The connection is unique for each request and will be reused if this is called again.
    """
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    """Closes the database again at the end of the request."""
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def create_tables():
    """Ensures all necessary tables exist in the database on startup."""
    db = sqlite3.connect(DATABASE)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS admins (
            user_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS voters (
            student_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            department TEXT,
            course TEXT,
            phone TEXT,
            email_verified INTEGER DEFAULT 0,
            phone_verified INTEGER DEFAULT 0,
            has_voted INTEGER DEFAULT 0,
            verification_photo_filename TEXT,
            front_id_photo_filename TEXT,
            back_id_photo_filename TEXT,
            status TEXT DEFAULT "approved"
        );
        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            party_name TEXT NOT NULL,
            photo_filename TEXT
        );
        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            voter_id TEXT NOT NULL,
            candidate_id INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            user_id TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT
        );
        CREATE TABLE IF NOT EXISTS election_winners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            election_year INTEGER NOT NULL,
            position TEXT NOT NULL,
            candidate_name TEXT NOT NULL,
            party_name TEXT,
            vote_count INTEGER,
            photo_filename TEXT
        );
    ''')
    
    # Migration for existing databases
    try:
        db.execute('ALTER TABLE admins ADD COLUMN is_super_admin INTEGER DEFAULT 0')
    except sqlite3.OperationalError:
        pass
    # Create a super admin if it doesn't exist
    if not db.execute('SELECT * FROM admins WHERE user_id = "superadmin"').fetchone():
        hashed_password = generate_password_hash("superadminpassword")
        db.execute('INSERT INTO admins (user_id, name, password, is_super_admin) VALUES (?, ?, ?, ?)', ("superadmin", "Super Admin", hashed_password, 1))

    # Initialize election status if it doesn't exist
    if not db.execute("SELECT 1 FROM settings WHERE key = 'election_status'").fetchone():
        db.execute("INSERT INTO settings (key, value) VALUES ('election_status', 'open')")

    # Initialize current election year if it doesn't exist
    if not db.execute("SELECT 1 FROM settings WHERE key = 'current_election_year'").fetchone():
        db.execute("INSERT INTO settings (key, value) VALUES ('current_election_year', '2026')")

    try:
        db.execute('ALTER TABLE candidates ADD COLUMN party_name TEXT DEFAULT "Independent"')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE candidates ADD COLUMN photo_filename TEXT')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE candidates ADD COLUMN election_year INTEGER')
        db.execute("UPDATE candidates SET election_year = '2026' WHERE election_year IS NULL")
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE voters ADD COLUMN email TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN phone TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN department TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN course TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN email_verified INTEGER DEFAULT 0')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN phone_verified INTEGER DEFAULT 0')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN verification_photo_filename TEXT')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE voters ADD COLUMN front_id_photo_filename TEXT')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE voters ADD COLUMN back_id_photo_filename TEXT')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE voters ADD COLUMN status TEXT DEFAULT "approved"')
    except sqlite3.OperationalError:
        pass # Column likely exists
    try:
        db.execute('ALTER TABLE voters ADD COLUMN first_name TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN middle_name TEXT')
    except sqlite3.OperationalError:
        pass
    try:
        db.execute('ALTER TABLE voters ADD COLUMN last_name TEXT')
    except sqlite3.OperationalError:
        pass
    db.commit()
    db.close()

def login_required(role=None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session or (role and session.get('role') != role):
                return redirect(url_for('login', next=request.url))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Handles user login for both voters and administrators."""
    # If user is already logged in, redirect them to their appropriate page
    if 'user_id' in session:
        if session.get('role') == 'admin':
            return redirect(url_for('admin_dashboard'))
        elif session.get('role') == 'voter':
            return redirect(url_for('index')) # The index route handles voted/not-voted logic

    if request.method == 'POST':
        user_id = request.form['user_id']
        password = request.form['password']
        db = get_db()
        
        # Admin Authentication
        admin = db.execute('SELECT * FROM admins WHERE user_id = ?', (user_id,)).fetchone()
        if admin:
            if check_password_hash(admin['password'], password):
                session['user_id'] = admin['user_id']
                session['role'] = 'admin'
                session['is_super_admin'] = admin['is_super_admin']
                flash('Admin login successful!', 'success')
                return redirect(url_for('admin_dashboard'))

        # Voter Authentication
        user = db.execute('SELECT * FROM voters WHERE student_id = ?', (user_id,)).fetchone()
        if user:
            if check_password_hash(user['password'], password):
                session['user_id'] = user['student_id']
                session['role'] = 'voter'

                if user['status'] == 'pending':
                    flash('Your account is pending approval by an administrator.', 'warning')
                    return redirect(url_for('login'))

                if user['has_voted']:
                     flash('You have already voted.', 'warning')
                     return redirect(url_for('results'))
                return redirect(url_for('index'))

        flash('Invalid credentials. Please try again.', 'danger')

    return render_template('login.html', title="Secure Login", next=request.args.get('next'))

@app.route('/')
def index():
    """Displays the main voting ballot page for logged-in voters."""
    if 'user_id' in session and session.get('role') == 'admin':
        return redirect(url_for('admin_dashboard'))

    if 'user_id' not in session or session.get('role') != 'voter':
        flash('Please log in to cast your vote.', 'warning')
        return redirect(url_for('login'))

    voter_id = session['user_id']
    db = get_db()
    
    # Check if election is closed
    status_row = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    if status_row and status_row['value'] == 'closed':
        flash('The election has ended. You can view the results below.', 'info')
        return redirect(url_for('results'))
        
    voter = db.execute('SELECT has_voted, status, phone_verified FROM voters WHERE student_id = ?', (voter_id,)).fetchone()
    if not voter:
        flash('Voter record not found.', 'danger')
        session.clear()
        return redirect(url_for('login'))

    if voter['status'] == 'pending':
        flash('Your account is pending approval by an administrator.', 'warning')
        session.clear()
        return redirect(url_for('login'))

    if voter['has_voted']:
        flash('You have already voted.', 'warning')
        return redirect(url_for('results'))

    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_year = year_row['value'] if year_row else '2026'
    candidates = db.execute('SELECT * FROM candidates WHERE election_year = ?', (current_year,)).fetchall()

    # Organize candidates by position
    positions = {}
    for candidate in candidates:
        if candidate['position'] not in positions:
            positions[candidate['position']] = []
        positions[candidate['position']].append(candidate)

    return render_template('index.html', title="Cast Your Vote", candidates=positions)

@app.route('/vote', methods=['POST'])
@login_required(role='voter')
def vote():
    """Processes the submitted vote and records it."""
    db = get_db()
    voter_id = session['user_id']

    # Check if election is closed
    status_row = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    if status_row and status_row['value'] == 'closed':
        flash('The election is closed.', 'danger')
        return redirect(url_for('results'))

    # Check if the voter has already voted
    voter = db.execute('SELECT has_voted FROM voters WHERE student_id = ?', (voter_id,)).fetchone()
    if voter and voter['has_voted']:
        flash('You have already cast your vote.', 'warning')
        return redirect(url_for('results'))

    # Process votes for each position
    for position, candidate_id in request.form.items():
        if position == 'Senator': # Handled separately below
            continue
        try:
            candidate_id = int(candidate_id)
            db.execute('INSERT INTO votes (voter_id, candidate_id) VALUES (?, ?)', (voter_id, candidate_id))
        except (ValueError, TypeError):
            flash(f'Invalid candidate selected for {position}.', 'danger')
            return redirect(url_for('index')) # Or back to ballot

    # Process votes for senators (checkboxes)
    senator_ids = request.form.getlist('Senator')
    for candidate_id in senator_ids:
        try:
            candidate_id = int(candidate_id)
            db.execute('INSERT INTO votes (voter_id, candidate_id) VALUES (?, ?)', (voter_id, candidate_id))
        except (ValueError, TypeError):
            flash('Invalid senator selection.', 'danger')
            return redirect(url_for('index'))

    # Mark voter as voted
    db.execute('UPDATE voters SET has_voted = 1 WHERE student_id = ?', (voter_id,))
    db.commit()

    flash('Thank you for voting! Your vote has been recorded.', 'success')
    return redirect(url_for('results'))

@app.route('/admin')
@login_required(role='admin')
def admin_dashboard():
    """Shows the administrator dashboard to manage the election."""
    db = get_db()
    status_row = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    election_status = status_row['value'] if status_row else 'open'
    
    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_election_year = year_row['value'] if year_row else '2026'
    
    return render_template('admin_dashboard.html', title="Admin Dashboard", election_status=election_status, current_election_year=current_election_year)

@app.route('/admin/set_election_year', methods=['POST'])
@login_required(role='admin')
def set_election_year():
    """Updates the current election year setting."""
    year = request.form.get('year')
    if year:
        db = get_db()
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('current_election_year', ?)", (year,))
        db.commit()
        flash(f'Current Election Year set to {year}.', 'success')
    
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/toggle_election', methods=['POST'])
@login_required(role='admin')
def toggle_election():
    """Toggles the election status between open and closed."""
    db = get_db()
    admin_user_id = session.get('user_id')
    current_status = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    new_status = 'closed' if current_status and current_status['value'] == 'open' else 'open'
    
    db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('election_status', ?)", (new_status,))
    db.commit()
    
    # Add to audit log
    db.execute(
        'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
        (admin_user_id, 'ELECTION STATUS CHANGE', f'Status changed to {new_status.upper()}')
    )
    db.commit()
    
    flash(f'Election is now {new_status.upper()}.', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/add_party_slate', methods=['GET', 'POST'])
@login_required(role='admin')
def add_party_slate():
    """Adds a complete party slate of candidates to the election."""
    if request.method == 'POST':
        party_name = request.form.get('party_name')
        # Define the slate of candidates from the form
        candidates_slate = {
            'President': request.form.get('president'),
            'Vice President': request.form.get('vice_president'),
            'Secretary': request.form.get('secretary'),
            'Treasurer': request.form.get('treasurer'),
            'Auditor': request.form.get('auditor')
        }
        
        # Map positions to their file input names
        photo_inputs = {
            'President': 'president_photo',
            'Vice President': 'vice_president_photo',
            'Secretary': 'secretary_photo',
            'Treasurer': 'treasurer_photo',
            'Auditor': 'auditor_photo'
        }
        
        senators = request.form.getlist('senator')
        senator_photos = request.files.getlist('senator_photo')

        if not party_name:
            flash('Party Name is a required field.', 'danger')
            return render_template('add_party_slate.html', title="Add Party Slate")

        db = get_db()
        try:
            year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
            current_year = year_row['value'] if year_row else '2026'

            for position, name in candidates_slate.items():
                if name:  # Only add if a candidate name was provided
                    photo_filename = None
                    if position in photo_inputs:
                        file = request.files.get(photo_inputs[position])
                        if file and allowed_file(file.filename):
                            filename = secure_filename(file.filename)
                            unique_filename = str(uuid.uuid4()) + "_" + filename
                            file.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], unique_filename))
                            photo_filename = unique_filename

                    db.execute('INSERT INTO candidates (name, position, party_name, photo_filename, election_year) VALUES (?, ?, ?, ?, ?)',
                               (name, position, party_name, photo_filename, current_year))
            
            for i, name in enumerate(senators):
                if name: # Only add if a name was provided
                    photo_filename = None
                    if i < len(senator_photos):
                        file = senator_photos[i]
                        if file and allowed_file(file.filename):
                            filename = secure_filename(file.filename)
                            unique_filename = str(uuid.uuid4()) + "_" + filename
                            file.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], unique_filename))
                            photo_filename = unique_filename

                    db.execute('INSERT INTO candidates (name, position, party_name, photo_filename, election_year) VALUES (?, ?, ?, ?, ?)',
                               (name, 'Senator', party_name, photo_filename, current_year))
            db.commit()
            flash(f'Party slate for "{party_name}" was added successfully.', 'success')
            return redirect(url_for('view_candidates'))
        except sqlite3.Error as e:
            db.rollback()
            flash(f'Error adding party slate: {str(e)}', 'danger')
    return render_template('add_party_slate.html', title="Add Party Slate")

@app.route('/admin/candidates')
@login_required(role='admin')
def view_candidates():
    """Displays a list of all registered candidates."""
    db = get_db()
    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_year = year_row['value'] if year_row else '2026'
    candidates_rows = db.execute('SELECT id, name, position, party_name, photo_filename FROM candidates WHERE election_year = ? ORDER BY party_name, position, name', (current_year,)).fetchall()
    candidates_rows = db.execute("SELECT id, name, position, party_name, photo_filename FROM candidates WHERE election_year = ? ORDER BY party_name, CASE position WHEN 'President' THEN 1 WHEN 'Vice President' THEN 2 WHEN 'Secretary' THEN 3 WHEN 'Treasurer' THEN 4 WHEN 'Auditor' THEN 5 WHEN 'Senator' THEN 6 ELSE 7 END, name", (current_year,)).fetchall()
    
    parties = {}
    for candidate in candidates_rows:
        party = candidate['party_name']
        if party not in parties:
            parties[party] = []
        parties[party].append(candidate)
    
    return render_template('view_candidates.html', title="Manage Candidates", parties=parties)

@app.route('/admin/candidates_history')
@login_required(role='admin')
def candidates_history():
    """Displays a list of all candidates grouped by year (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    
    # Get all distinct years
    years_query = db.execute('SELECT DISTINCT election_year FROM candidates WHERE election_year IS NOT NULL ORDER BY election_year DESC').fetchall()
    years = [row['election_year'] for row in years_query]
    
    selected_year = request.args.get('year')
    search_query = request.args.get('search', '')
    page = request.args.get('page', 1, type=int)
    per_page = 6
    
    base_query = 'SELECT * FROM candidates'
    count_query = 'SELECT COUNT(*) FROM candidates'
    params = []
    conditions = []

    if selected_year:
        conditions.append('election_year = ?')
        params.append(selected_year)

    if search_query:
        conditions.append('(name LIKE ? OR party_name LIKE ? OR position LIKE ?)')
        params.extend([f'%{search_query}%', f'%{search_query}%', f'%{search_query}%'])
    
    if conditions:
        where_clause = ' WHERE ' + ' AND '.join(conditions)
        base_query += where_clause
        count_query += where_clause
    
    total_records = db.execute(count_query, params).fetchone()[0]
    total_pages = (total_records + per_page - 1) // per_page
    
    query = base_query + ' ORDER BY election_year DESC, party_name, position, name LIMIT ? OFFSET ?'
    query = base_query + " ORDER BY election_year DESC, party_name, CASE position WHEN 'President' THEN 1 WHEN 'Vice President' THEN 2 WHEN 'Secretary' THEN 3 WHEN 'Treasurer' THEN 4 WHEN 'Auditor' THEN 5 WHEN 'Senator' THEN 6 ELSE 7 END, name LIMIT ? OFFSET ?"
    params.extend([per_page, (page - 1) * per_page])
    
    candidates = db.execute(query, params).fetchall()
    
    # Organize by year
    candidates_by_year = {}
    for candidate in candidates:
        year = candidate['election_year']
        if year not in candidates_by_year:
            candidates_by_year[year] = []
        candidates_by_year[year].append(candidate)
        
    return render_template('candidates_history.html', title="Candidates History", candidates_by_year=candidates_by_year, years=years, selected_year=selected_year, current_page=page, total_pages=total_pages, search=search_query)

@app.route('/admin/candidates_history/print')
@login_required(role='admin')
def print_candidates_history():
    """Generates a printable document of the candidates list (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    selected_year = request.args.get('year')
    
    # Fetch all records without pagination
    query = "SELECT * FROM candidates"
    params = []
    
    if selected_year:
        query += " WHERE election_year = ?"
        params.append(selected_year)
    
    # Sort by Year, then Position Rank (President first), then Party, then Name
    query += " ORDER BY election_year DESC, party_name, CASE position WHEN 'President' THEN 1 WHEN 'Vice President' THEN 2 WHEN 'Secretary' THEN 3 WHEN 'Treasurer' THEN 4 WHEN 'Auditor' THEN 5 WHEN 'Senator' THEN 6 ELSE 7 END, name"
    
    candidates = db.execute(query, params).fetchall()
    
    candidates_by_year = {}
    for candidate in candidates:
        year = candidate['election_year']
        if year not in candidates_by_year:
            candidates_by_year[year] = []
        candidates_by_year[year].append(candidate)
        
    return render_template('print_candidates.html', candidates_by_year=candidates_by_year)

@app.route('/admin/edit_candidate/<int:id>', methods=['GET', 'POST'])
@login_required(role='admin')
def edit_candidate(id):
    """Edits an existing candidate."""
    db = get_db()
    if request.method == 'POST':
        name = request.form['name']
        position = request.form['position']
        party_name = request.form['party_name']
        
        file = request.files.get('photo')
        if file and allowed_file(file.filename):
            filename = secure_filename(file.filename)
            unique_filename = str(uuid.uuid4()) + "_" + filename
            file.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], unique_filename))
            db.execute('UPDATE candidates SET name = ?, position = ?, party_name = ?, photo_filename = ? WHERE id = ?',
                       (name, position, party_name, unique_filename, id))
        else:
            db.execute('UPDATE candidates SET name = ?, position = ?, party_name = ? WHERE id = ?',
                       (name, position, party_name, id))
            
        db.commit()
        flash('Candidate updated successfully.', 'success')
        return redirect(url_for('view_candidates'))
    
    candidate = db.execute('SELECT * FROM candidates WHERE id = ?', (id,)).fetchone()
    return render_template('edit_candidate.html', title="Edit Candidate", candidate=candidate)

@app.route('/admin/delete_candidate/<int:id>', methods=['POST'])
@login_required(role='admin')
def delete_candidate(id):
    """Deletes a candidate from the system."""
    db = get_db()
    db.execute('DELETE FROM candidates WHERE id = ?', (id,))
    # Optional: Delete votes associated with this candidate to maintain integrity
    db.execute('DELETE FROM votes WHERE candidate_id = ?', (id,))
    db.commit()
    flash('Candidate deleted successfully.', 'success')
    return redirect(url_for('view_candidates'))

@app.route('/admin/voters')
@login_required(role='admin')
def manage_voters():
    """Displays a list of all registered voters for management."""
    page = request.args.get('page', 1, type=int)
    per_page = 10
    search_query = request.args.get('search', '')
    filter_voted = request.args.get('voted', '')
    filter_department = request.args.get('department', '')
    filter_status = request.args.get('status', '')

    db = get_db()

    # Get all departments for the filter dropdown
    departments = db.execute('SELECT DISTINCT department FROM voters WHERE department IS NOT NULL AND department != "" ORDER BY department').fetchall()

    base_query = 'SELECT student_id, name, department, course, phone, has_voted, verification_photo_filename, front_id_photo_filename, back_id_photo_filename, status FROM voters'
    count_query = 'SELECT COUNT(*) FROM voters'
    where_clauses = []
    params = []

    if search_query:
        where_clauses.append('(name LIKE ? OR student_id LIKE ?)')
        params.extend([f'%{search_query}%', f'%{search_query}%'])

    if filter_voted == 'yes':
        where_clauses.append('has_voted = 1')
    elif filter_voted == 'no':
        where_clauses.append('has_voted = 0')

    if filter_department:
        where_clauses.append('department = ?')
        params.append(filter_department)

    if filter_status:
        where_clauses.append('status = ?')
        params.append(filter_status)

    where_sql = ''
    if where_clauses:
        where_sql = ' WHERE ' + ' AND '.join(where_clauses)

    # Pagination counts
    total_records = db.execute(count_query + where_sql, params).fetchone()[0]
    total_pages = (total_records + per_page - 1) // per_page

    # Fetch paginated data
    query = base_query + where_sql + ' ORDER BY status DESC, name LIMIT ? OFFSET ?'
    params.extend([per_page, (page - 1) * per_page])

    voters = db.execute(query, params).fetchall()

    return render_template('manage_voters.html', title="Manage Voters", voters=voters,
                           current_page=page, total_pages=total_pages,
                           search=search_query, filter_voted=filter_voted,
                           departments=departments, filter_department=filter_department,
                           filter_status=filter_status)

@app.route('/admin/admins')
@login_required(role='admin')
def manage_admins():
    """Displays a list of all admins (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    admins = db.execute('SELECT * FROM admins').fetchall()
    return render_template('manage_admins.html', title="Manage Admins", admins=admins)

@app.route('/admin/add_admin', methods=['POST'])
@login_required(role='admin')
def add_admin():
    """Adds a new administrator (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    user_id = request.form['user_id']
    name = request.form['name']
    password = request.form['password']

    if len(password) < 8:
        flash('Password must be at least 8 characters long.', 'danger')
        return redirect(url_for('manage_admins'))

    db = get_db()
    if db.execute('SELECT * FROM admins WHERE user_id = ?', (user_id,)).fetchone():
        flash('Admin ID already exists.', 'danger')
        return redirect(url_for('manage_admins'))

    hashed_password = generate_password_hash(password)
    try:
        db.execute('INSERT INTO admins (user_id, name, password, is_super_admin) VALUES (?, ?, ?, 0)',
                   (user_id, name, hashed_password))
        db.commit()
        flash('New administrator added successfully.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'Error adding admin: {str(e)}', 'danger')

    return redirect(url_for('manage_admins'))

@app.route('/admin/delete_admin/<user_id>', methods=['POST'])
@login_required(role='admin')
def delete_admin(user_id):
    """Deletes an administrator (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    if user_id == session['user_id']:
        flash('You cannot delete your own account.', 'danger')
        return redirect(url_for('manage_admins'))

    db = get_db()
    admin_user_id = session.get('user_id')
    db.execute('DELETE FROM admins WHERE user_id = ?', (user_id,))
    
    # Add to audit log
    db.execute(
        'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
        (admin_user_id, 'DELETE ADMIN', f'Deleted admin account: {user_id}')
    )
    
    db.commit()
    flash('Administrator account deleted.', 'success')
    return redirect(url_for('manage_admins'))

@app.route('/admin/bulk_delete', methods=['POST'])
@login_required(role='admin')
def bulk_delete_voters():
    """Deletes multiple voters at once."""
    voter_ids_to_delete = request.form.getlist('voter_ids')
    if not voter_ids_to_delete:
        flash('No voters selected for bulk deletion.', 'warning')
        return redirect(request.referrer or url_for('manage_voters'))

    # Prevent admin from deleting their own account
    if session['user_id'] in voter_ids_to_delete and session['user_id'] != "superadmin":
        flash('You cannot delete your own account.', 'danger')
        return redirect(request.referrer or url_for('manage_voters'))

    db = get_db()
    admin_user_id = session.get('user_id')
    try:
        placeholders = ','.join('?' for _ in voter_ids_to_delete)
        # Also delete any votes cast by these voters to maintain integrity
        db.execute(f'DELETE FROM votes WHERE voter_id IN ({placeholders})', voter_ids_to_delete)
        # Now delete the voters
        db.execute(f'DELETE FROM voters WHERE student_id IN ({placeholders})', voter_ids_to_delete)
        
        # Add to audit log
        count = len(voter_ids_to_delete)
        ids_str = ', '.join(voter_ids_to_delete)
        db.execute(
            'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
            (admin_user_id, 'BULK DELETE VOTERS', f'Deleted {count} voters: {ids_str}')
        )
        
        db.commit()
        flash(f'{len(voter_ids_to_delete)} voters have been deleted.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'An error occurred during bulk deletion: {str(e)}', 'danger')

    return redirect(request.referrer or url_for('manage_voters'))

@app.route('/admin/archive_results', methods=['POST'])
@login_required(role='admin')
def archive_results():
    """Archives the current election winners to the history table."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    year = request.form.get('year')
    if not year:
        flash('Election year is required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    
    # Check if results for this year already exist
    if db.execute('SELECT 1 FROM election_winners WHERE election_year = ?', (year,)).fetchone():
        flash(f'Results for year {year} are already archived.', 'warning')
        return redirect(url_for('admin_dashboard'))

    # 1. Get all candidates and their vote counts
    candidates = db.execute('SELECT * FROM candidates').fetchall()
    
    # Group candidates by position
    positions = {}
    for cand in candidates:
        votes = db.execute('SELECT COUNT(*) FROM votes WHERE candidate_id = ?', (cand['id'],)).fetchone()[0]
        if cand['position'] not in positions:
            positions[cand['position']] = []
        
        positions[cand['position']].append({
            'name': cand['name'],
            'party': cand['party_name'],
            'votes': votes,
            'photo': cand['photo_filename']
        })

    # 2. Determine winners and save
    admin_user_id = session.get('user_id')
    count_archived = 0

    try:
        for position, candidate_list in positions.items():
            # Sort by votes descending
            candidate_list.sort(key=lambda x: x['votes'], reverse=True)
            
            # Determine how many winners to pick (Top 12 for Senators, Top 1 for others)
            limit = 12 if position.lower() == 'senator' else 1
            winners = candidate_list[:limit]

            for winner in winners:
                if winner['votes'] > 0: # Only archive if they actually received votes? Or archive regardless. Let's archive.
                    db.execute('''
                        INSERT INTO election_winners (election_year, position, candidate_name, party_name, vote_count, photo_filename)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', (year, position, winner['name'], winner['party'], winner['votes'], winner['photo']))
                    count_archived += 1

        # Log action
        db.execute('INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
                   (admin_user_id, 'ARCHIVE RESULTS', f'Archived {count_archived} winners for year {year}'))
        
        db.commit()
        flash(f'Successfully archived {count_archived} winners for the year {year}.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'Error archiving results: {str(e)}', 'danger')

    return redirect(url_for('admin_dashboard'))


@app.route('/admin/reset_archive', methods=['POST'])
@login_required(role='admin')
def reset_archive():
    """Resets the election winners archive (Hall of Fame)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    admin_user_id = session.get('user_id')
    try:
        db.execute('DELETE FROM election_winners')
        
        # Add to audit log
        db.execute(
            'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
            (admin_user_id, 'RESET ARCHIVE', 'Deleted all records from the Hall of Fame history.')
        )
        
        db.commit()
        flash('Election archive has been reset successfully.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'Error resetting archive: {str(e)}', 'danger')
        
    return redirect(url_for('admin_dashboard'))

@app.route('/admin/reset_election', methods=['POST'])
@login_required(role='admin')
def reset_election():
    """Resets the election: clears all votes and resets voter status."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))
        
    db = get_db()
    admin_user_id = session.get('user_id')
    try:
        db.execute('DELETE FROM votes')
        db.execute('UPDATE voters SET has_voted = 0')

        # Add to audit log
        db.execute(
            'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
            (admin_user_id, 'ELECTION RESET', 'All votes were deleted and voter statuses were reset.')
        )

        db.commit()
        flash('Election has been reset successfully. All votes cleared and voters can vote again.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'Error resetting election: {str(e)}', 'danger')
    return redirect(url_for('results'))

@app.route('/admin/audit_log')
@login_required(role='admin')
def audit_log():
    """Displays the audit log for administrative actions (Super Admin only)."""
    if not session.get('is_super_admin'):
        flash('Access denied. Super Admin privileges required.', 'danger')
        return redirect(url_for('admin_dashboard'))

    db = get_db()
    
    # Pagination and Filter parameters
    page = request.args.get('page', 1, type=int)
    per_page = 20
    per_page = 10
    filter_user = request.args.get('user_id', '')
    filter_action = request.args.get('action', '')

    base_query = 'SELECT * FROM audit_log'
    count_query = 'SELECT COUNT(*) FROM audit_log'
    params = []
    conditions = []

    if filter_user:
        conditions.append('user_id = ?')
        params.append(filter_user)
    
    if filter_action:
        conditions.append('action = ?')
        params.append(filter_action)
    
    where_clause = ''
    if conditions:
        where_clause = ' WHERE ' + ' AND '.join(conditions)
    
    # Calculate total pages
    total_records = db.execute(count_query + where_clause, params).fetchone()[0]
    total_pages = (total_records + per_page - 1) // per_page
    
    # Fetch paginated data
    query = base_query + where_clause + ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
    params.extend([per_page, (page - 1) * per_page])
    
    logs = db.execute(query, params).fetchall()

    # Get distinct values for filters
    users = db.execute('SELECT DISTINCT user_id FROM audit_log ORDER BY user_id').fetchall()
    actions = db.execute('SELECT DISTINCT action FROM audit_log ORDER BY action').fetchall()

    return render_template('audit_log.html', title="Audit Log", logs=logs, 
                           users=users, actions=actions, 
                           filter_user=filter_user, filter_action=filter_action,
                           current_page=page, total_pages=total_pages)

@app.route('/admin/add_voter', methods=['GET', 'POST'])
@login_required(role='admin')
def add_voter():
    """Allows admin to add a new voter."""
    if request.method == 'POST':
        student_id = request.form['student_id']
        first_name = request.form['first_name']
        middle_name = request.form.get('middle_name', '')
        last_name = request.form['last_name']
        name = f"{first_name} {middle_name} {last_name}".strip().replace('  ', ' ')
        password = request.form['password']
        department = request.form.get('department')
        course = request.form.get('course')
        phone_number = request.form.get('phone_number')
        verification_photo = request.files.get('verification_photo')
        front_id_photo = request.files.get('front_id_photo')
        back_id_photo = request.files.get('back_id_photo')
        
        # Security Validation
        if len(student_id) < 5:
            flash('Student ID must be at least 5 characters long.', 'danger')
            return render_template('add_voter.html', title='Add Voter')
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        if not phone_number or not phone_number.strip():
            flash('Phone number is required.', 'danger')
            return render_template('add_voter.html', title='Add Voter')
        if not phone_number.isdigit():
            flash('Phone number must contain only numbers.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        if not re.match(r'^202[3-8]-\d{3}$', student_id):
            flash('Student ID must follow the format YYYY-XXX (e.g., 2025-001) with year 2023-2028.', 'danger')
        if not re.match(r'^20\d{2}-\d{3}$', student_id):
            flash('Student ID must follow the format YYYY-XXX (e.g., 2025-001).', 'danger')
            return render_template('add_voter.html', title='Add Voter')
        
        if not verification_photo or verification_photo.filename == '':
            flash('Verification photo (Student holding ID) is required.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        if not front_id_photo or front_id_photo.filename == '':
            flash('Photo of Front ID is required.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        if not back_id_photo or back_id_photo.filename == '':
            flash('Photo of Back ID is required.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        if not allowed_file(verification_photo.filename) or not allowed_file(front_id_photo.filename) or not allowed_file(back_id_photo.filename):
            flash('Invalid file type for ID photos. Only images are allowed.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        db = get_db()

        if db.execute('SELECT * FROM voters WHERE student_id = ?', (student_id,)).fetchone():
            flash('Student ID already exists.', 'danger')
            return render_template('add_voter.html', title='Add Voter')

        verification_filename = str(uuid.uuid4()) + "_" + secure_filename(verification_photo.filename)
        verification_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], verification_filename))

        front_id_filename = str(uuid.uuid4()) + "_" + secure_filename(front_id_photo.filename)
        front_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], front_id_filename))

        back_id_filename = str(uuid.uuid4()) + "_" + secure_filename(back_id_photo.filename)
        back_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], back_id_filename))

        hashed_password = generate_password_hash(password)
        try:
            db.execute(
                'INSERT INTO voters (student_id, name, first_name, middle_name, last_name, password, department, course, phone, verification_photo_filename, front_id_photo_filename, back_id_photo_filename, status, phone_verified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (student_id, name, first_name, middle_name, last_name, hashed_password, department, course, phone_number, verification_filename, front_id_filename, back_id_filename, 'approved', 1)
            )
            db.commit()
            flash('Voter added successfully.', 'success')
            return redirect(url_for('manage_voters'))
        except sqlite3.Error as e:
            db.rollback()
            flash(f'Error adding voter: {str(e)}', 'danger')

    return render_template('add_voter.html', title='Add Voter')

@app.route('/admin/edit_voter/<student_id>', methods=['GET', 'POST'])
@login_required(role='admin')
def edit_voter(student_id):
    """Allows admin to edit a voter's details."""
    db = get_db()
    if request.method == 'POST':
        first_name = request.form['first_name']
        middle_name = request.form.get('middle_name', '')
        last_name = request.form['last_name']
        name = f"{first_name} {middle_name} {last_name}".strip().replace('  ', ' ')
        department = request.form.get('department')
        course = request.form.get('course')
        phone_number = request.form.get('phone_number')
        password = request.form.get('password') # Optional password reset
        verification_photo = request.files.get('verification_photo')
        front_id_photo = request.files.get('front_id_photo')
        back_id_photo = request.files.get('back_id_photo')

        db.execute('UPDATE voters SET name = ?, first_name = ?, middle_name = ?, last_name = ?, department = ?, course = ?, phone = ? WHERE student_id = ?', (name, first_name, middle_name, last_name, department, course, phone_number, student_id))

        if password:
            hashed_password = generate_password_hash(password)
            db.execute('UPDATE voters SET password = ? WHERE student_id = ?', (hashed_password, student_id))

        if verification_photo and allowed_file(verification_photo.filename):
            verification_filename = str(uuid.uuid4()) + "_" + secure_filename(verification_photo.filename)
            verification_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], verification_filename))
            db.execute('UPDATE voters SET verification_photo_filename = ? WHERE student_id = ?', (verification_filename, student_id))

        if front_id_photo and allowed_file(front_id_photo.filename):
            front_id_filename = str(uuid.uuid4()) + "_" + secure_filename(front_id_photo.filename)
            front_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], front_id_filename))
            db.execute('UPDATE voters SET front_id_photo_filename = ? WHERE student_id = ?', (front_id_filename, student_id))

        if back_id_photo and allowed_file(back_id_photo.filename):
            back_id_filename = str(uuid.uuid4()) + "_" + secure_filename(back_id_photo.filename)
            back_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], back_id_filename))
            db.execute('UPDATE voters SET back_id_photo_filename = ? WHERE student_id = ?', (back_id_filename, student_id))

        db.commit()
        flash('Voter updated successfully.', 'success')
        return redirect(url_for('manage_voters'))
    
    voter = db.execute('SELECT * FROM voters WHERE student_id = ?', (student_id,)).fetchone()
    return render_template('edit_voter.html', title='Edit Voter', voter=voter)

@app.route('/admin/delete_voter/<student_id>', methods=['POST'])
@login_required(role='admin')
def delete_voter(student_id):
    """Deletes a voter from the system."""
    db = get_db()
    admin_user_id = session.get('user_id')
    # Also delete any votes cast by this voter to maintain integrity
    db.execute('DELETE FROM votes WHERE voter_id = ?', (student_id,))
    db.execute('DELETE FROM voters WHERE student_id = ?', (student_id,))
    
    # Add to audit log
    db.execute(
        'INSERT INTO audit_log (user_id, action, details) VALUES (?, ?, ?)',
        (admin_user_id, 'DELETE VOTER', f'Deleted voter: {student_id}')
    )
    
    db.commit()
    flash('Voter deleted successfully.', 'success')
    return redirect(url_for('manage_voters'))

@app.route('/admin/approve_voter/<student_id>', methods=['POST'])
@login_required(role='admin')
def approve_voter(student_id):
    """Approves a pending voter registration."""
    db = get_db()
    db.execute('UPDATE voters SET status = "approved", phone_verified = 1 WHERE student_id = ?', (student_id,))
    db.commit()
    flash('Voter approved successfully.', 'success')
    return redirect(url_for('manage_voters'))

@app.route('/admin/reject_voter/<student_id>', methods=['POST'])
@login_required(role='admin')
def reject_voter(student_id):
    """Rejects a pending voter registration and deletes the record."""
    db = get_db()
    # Delete the uploaded photo to clean up
    voter = db.execute('SELECT verification_photo_filename FROM voters WHERE student_id = ?', (student_id,)).fetchone()
    if voter and voter['verification_photo_filename']:
        try:
            os.remove(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], voter['verification_photo_filename']))
        except OSError:
            pass
    db.execute('DELETE FROM voters WHERE student_id = ?', (student_id,))
    db.commit()
    flash('Voter registration rejected and removed.', 'success')
    return redirect(url_for('manage_voters'))

@app.route('/admin/bulk_approve', methods=['POST'])
@login_required(role='admin')
def bulk_approve_voters():
    """Approves multiple pending voters at once."""
    voter_ids_to_approve = request.form.getlist('voter_ids')
    if not voter_ids_to_approve:
        flash('No voters selected for bulk approval.', 'warning')
        return redirect(request.referrer or url_for('manage_voters'))

    db = get_db()
    try:
        placeholders = ','.join('?' for _ in voter_ids_to_approve)
        query = f'UPDATE voters SET status = "approved", phone_verified = 1 WHERE student_id IN ({placeholders})'
        db.execute(query, voter_ids_to_approve)
        db.commit()
        flash(f'{len(voter_ids_to_approve)} voters have been approved.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'An error occurred during bulk approval: {str(e)}', 'danger')
    
    return redirect(request.referrer or url_for('manage_voters'))

@app.route('/results')
def results():
    """Displays the real-time election results to the public."""
    db = get_db()
    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_year = year_row['value'] if year_row else '2026'
    candidates = db.execute('SELECT * FROM candidates WHERE election_year = ?', (current_year,)).fetchall()
    results_data = {}
    
    status_row = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    election_status = status_row['value'] if status_row else 'open'

    end_time_row = db.execute("SELECT value FROM settings WHERE key = 'election_end_time'").fetchone()
    election_end_time = end_time_row['value'] if end_time_row else None

    total_votes = db.execute('SELECT COUNT(*) FROM votes').fetchone()[0]
    voters_count = db.execute('SELECT COUNT(*) FROM voters').fetchone()[0]
    voted_count = db.execute('SELECT COUNT(*) FROM voters WHERE has_voted = 1').fetchone()[0]
    
    # Breakdown by Department (School Level)
    dept_rows = db.execute('SELECT department, COUNT(*) as count FROM voters WHERE has_voted = 1 GROUP BY department').fetchall()
    department_stats = {row['department']: row['count'] for row in dept_rows if row['department']}

    # Breakdown by Batch Year (extracted from Student ID, e.g., 2025)
    year_rows = db.execute('SELECT substr(student_id, 1, 4) as year, COUNT(*) as count FROM voters WHERE has_voted = 1 GROUP BY year').fetchall()
    year_stats = {row['year']: row['count'] for row in year_rows if row['year']}
    
    results_data['Total Votes'] = voted_count
    results_data['Voters Turnout'] = f'{voted_count / voters_count * 100:.2f}%' if voters_count > 0 else '0%'
    results_data['Department Stats'] = department_stats
    results_data['Year Stats'] = year_stats
    results_data['Candidate_Parties'] = {}
    
    for candidate in candidates:
        if candidate['position'] not in results_data:
            results_data[candidate['position']] = {}
        vote_count = db.execute('SELECT COUNT(*) FROM votes WHERE candidate_id = ?', (candidate['id'],)).fetchone()[0]
        results_data[candidate['position']][candidate['name']] = vote_count
        results_data['Candidate_Parties'][candidate['name']] = candidate['party_name']

    return render_template('results.html', title="Live Election Results", results=results_data, election_status=election_status, election_end_time=election_end_time, current_election_year=current_year)

@app.route('/present_winners')
def present_winners():
    """Displays a slideshow of the current leading candidates."""
    db = get_db()
    
    # Check election status - only allow if closed
    status_row = db.execute("SELECT value FROM settings WHERE key = 'election_status'").fetchone()
    if status_row and status_row['value'] != 'closed':
        flash('Winners can only be presented after the election is closed.', 'warning')
        return redirect(url_for('results'))

    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_year = year_row['value'] if year_row else '2026'
    
    candidates = db.execute('SELECT * FROM candidates WHERE election_year = ?', (current_year,)).fetchall()
    
    positions = {}
    for cand in candidates:
        votes = db.execute('SELECT COUNT(*) FROM votes WHERE candidate_id = ?', (cand['id'],)).fetchone()[0]
        if cand['position'] not in positions:
            positions[cand['position']] = []
        
        positions[cand['position']].append({
            'name': cand['name'],
            'party': cand['party_name'],
            'votes': votes,
            'photo': cand['photo_filename'],
            'position': cand['position']
        })

    slides = []
    # Define priority order for display
    priority_order = ['President', 'Vice President', 'Secretary', 'Treasurer', 'Auditor', 'Senator']
    sorted_pos_keys = sorted(positions.keys(), key=lambda x: priority_order.index(x) if x in priority_order else 999)

    for pos in sorted_pos_keys:
        candidates_list = positions[pos]
        # Sort by votes desc
        candidates_list.sort(key=lambda x: x['votes'], reverse=True)
        
        limit = 12 if pos.lower() == 'senator' else 1
        leaders = candidates_list[:limit]
        
        for i, leader in enumerate(leaders):
            leader['rank'] = i + 1 if pos.lower() == 'senator' else None
            slides.append(leader)

    return render_template('present_winners.html', title="Winners Reveal", slides=slides)

@app.route('/hall_of_fame')
def hall_of_fame():
    """Displays the history of election winners."""
    search_query = request.args.get('search', '')
    db = get_db()
    
    query = 'SELECT * FROM election_winners'
    params = []
    
    if search_query:
        query += ' WHERE candidate_name LIKE ? OR election_year LIKE ?'
        params.extend([f'%{search_query}%', f'%{search_query}%'])
    
    query += ' ORDER BY election_year DESC, position, vote_count DESC'
    
    rows = db.execute(query, params).fetchall()
    
    history = {}
    for row in rows:
        year = row['election_year']
        if year not in history:
            history[year] = []
        history[year].append(row)
        
    return render_template('past_winners.html', title="Hall of Fame", history=history, search=search_query)

@app.route('/api/results')
def api_results():
    """Returns the real-time election results as JSON."""
    db = get_db()
    year_row = db.execute("SELECT value FROM settings WHERE key = 'current_election_year'").fetchone()
    current_year = year_row['value'] if year_row else '2026'
    candidates = db.execute('SELECT * FROM candidates WHERE election_year = ?', (current_year,)).fetchall()
    results_data = {}
    
    total_votes = db.execute('SELECT COUNT(*) FROM votes').fetchone()[0]
    voters_count = db.execute('SELECT COUNT(*) FROM voters').fetchone()[0]
    voted_count = db.execute('SELECT COUNT(*) FROM voters WHERE has_voted = 1').fetchone()[0]

    # Breakdown by Department
    dept_rows = db.execute('SELECT department, COUNT(*) as count FROM voters WHERE has_voted = 1 GROUP BY department').fetchall()
    department_stats = {row['department']: row['count'] for row in dept_rows if row['department']}

    # Breakdown by Batch Year
    year_rows = db.execute('SELECT substr(student_id, 1, 4) as year, COUNT(*) as count FROM voters WHERE has_voted = 1 GROUP BY year').fetchall()
    year_stats = {row['year']: row['count'] for row in year_rows if row['year']}
    
    results_data['Total Votes'] = voted_count
    results_data['Voters Turnout'] = f'{voted_count / voters_count * 100:.2f}%' if voters_count > 0 else '0%'
    results_data['Department Stats'] = department_stats
    results_data['Year Stats'] = year_stats
    results_data['Candidate_Parties'] = {}
    
    for candidate in candidates:
        if candidate['position'] not in results_data:
            results_data[candidate['position']] = {}
        vote_count = db.execute('SELECT COUNT(*) FROM votes WHERE candidate_id = ?', (candidate['id'],)).fetchone()[0]
        results_data[candidate['position']][candidate['name']] = vote_count
        results_data['Candidate_Parties'][candidate['name']] = candidate['party_name']
        
    return jsonify(results_data)

@app.route('/logout')
def logout():
    """Logs the user out by clearing the session."""
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registers a new voter."""
    if request.method == 'POST':
        user_id = request.form['user_id']
        first_name = request.form['first_name']
        middle_name = request.form.get('middle_name', '')
        last_name = request.form['last_name']
        name = f"{first_name} {middle_name} {last_name}".strip().replace('  ', ' ')
        password = request.form['password']
        department = request.form.get('department')
        course = request.form.get('course')
        phone_number = request.form.get('phone_number')
        verification_photo = request.files.get('verification_photo')
        front_id_photo = request.files.get('front_id_photo')
        back_id_photo = request.files.get('back_id_photo')
        privacy_agreement = request.form.get('privacy_agreement')
        
        if not privacy_agreement:
            flash('You must agree to the Data Privacy Policy to register.', 'danger')
            return render_template('register.html', title='Register')

        # Security Validation
        if len(user_id) < 5:
            flash('User ID must be at least 5 characters long.', 'danger')
            return render_template('register.html', title='Register')
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return render_template('register.html', title='Register')

        if not phone_number or not phone_number.strip():
            flash('Phone number is required.', 'danger')
            return render_template('register.html', title='Register')
        if not phone_number.isdigit():
            flash('Phone number must contain only numbers.', 'danger')
            return render_template('register.html', title='Register')

        if user_id == password:
            flash('Password cannot be the same as your User ID.', 'danger')
            return render_template('register.html', title='Register')
        if not re.match(r'^202[3-8]-\d{3}$', user_id):
            flash('Student ID must follow the format YYYY-XXX (e.g., 2025-001) with year 2023-2028.', 'danger')
        if not re.match(r'^20\d{2}-\d{3}$', user_id):
            flash('Student ID must follow the format YYYY-XXX (e.g., 2025-001).', 'danger')
            return render_template('register.html', title='Register')
        
        if not verification_photo or verification_photo.filename == '':
            flash('Verification photo (Student holding ID) is required for voter registration.', 'danger')
            return render_template('register.html', title='Register')

        if not front_id_photo or front_id_photo.filename == '':
            flash('Photo of Front ID is required.', 'danger')
            return render_template('register.html', title='Register')

        if not back_id_photo or back_id_photo.filename == '':
            flash('Photo of Back ID is required.', 'danger')
            return render_template('register.html', title='Register')

        if not allowed_file(verification_photo.filename) or not allowed_file(front_id_photo.filename) or not allowed_file(back_id_photo.filename):
            flash('Invalid file type for ID photos. Only images are allowed.', 'danger')
            return render_template('register.html', title='Register')

        db = get_db()
        hashed_password = generate_password_hash(password)

        try:
            if db.execute('SELECT * FROM voters WHERE student_id = ?', (user_id,)).fetchone():
                flash('Student ID already registered.', 'danger')
                return render_template('register.html', title='Register')
            
            verification_filename = str(uuid.uuid4()) + "_" + secure_filename(verification_photo.filename)
            verification_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], verification_filename))

            front_id_filename = str(uuid.uuid4()) + "_" + secure_filename(front_id_photo.filename)
            front_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], front_id_filename))

            back_id_filename = str(uuid.uuid4()) + "_" + secure_filename(back_id_photo.filename)
            back_id_photo.save(os.path.join(app.root_path, app.config['UPLOAD_FOLDER'], back_id_filename))

            db.execute(
                'INSERT INTO voters (student_id, name, first_name, middle_name, last_name, password, department, course, phone, verification_photo_filename, front_id_photo_filename, back_id_photo_filename, status, phone_verified) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (user_id, name, first_name, middle_name, last_name, hashed_password, department, course, phone_number, verification_filename, front_id_filename, back_id_filename, 'pending', 1))
            
            flash('Voter registration successful! Please wait for admin approval.', 'success')

            db.commit()
        except sqlite3.Error as e:
            db.rollback()
            flash(f'Registration failed: {str(e)}', 'danger')
            return render_template('register.html', title='Register')
        
        return redirect(url_for('login'))

    return render_template('register.html', title='Register')

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        create_tables()
    else:
        create_tables()
        
    if not os.path.exists(app.config['UPLOAD_FOLDER']):
        os.makedirs(app.config['UPLOAD_FOLDER'])
        
    app.run(debug=True)
