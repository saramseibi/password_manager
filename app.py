from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_wtf. csrf import CSRFProtect
import re
import string
import secrets
from datetime import datetime
from secure_file_storage import SecureFileStorage  # Votre fichier existant
import secrets
import string
from flask import jsonify
app = Flask(__name__)
app.secret_key = 'your-secret-key-change-in-production'
csrf = CSRFProtect(app)

# Initialiser le stockage sécurisé
MASTER_KEY = "ma_cle_maitre_sha256_2024"
storage = SecureFileStorage(MASTER_KEY)

def calculate_password_strength(password):
    
    if not password:
        return 0
    
    score = 0
    
    # Longueur (40 points max)
    if len(password) >= 8: score += 20
    if len(password) >= 12: score += 10
    if len(password) >= 16: score += 10
    
    # Complexité (60 points max)
    if any(c.islower() for c in password): score += 15  # minuscules
    if any(c.isupper() for c in password): score += 15  # majuscules
    if any(c.isdigit() for c in password): score += 15  # chiffres
    if any(c in "!@#$%^&*(),. ?\":{}|<>" for c in password): score += 15  # symboles
    
    return min(score, 100)

def get_password_strength_label(score):
    """Retourne le label et la classe CSS de force du mot de passe"""
    if score >= 80:
        return "TRÈS FORT", "success"
    elif score >= 60:
        return "FORT", "success" 
    elif score >= 40:
        return "MOYEN", "warning"
    elif score >= 20:
        return "FAIBLE", "danger"
    else:
        return "TRÈS FAIBLE", "danger"

def analyze_user_passwords(user_passwords):
    """Analyse tous les mots de passe d'un utilisateur"""
    if not user_passwords:
        return {
            'total': 0,
            'strong': [],
            'medium': [],
            'weak': [],
            'very_weak': [],
            'overall_score': 0,
            'recommendations': ['Ajoutez des mots de passe pour commencer l\'analyse']
        }
    
    strong_passwords = []      # >= 60
    medium_passwords = []      # 40-59
    weak_passwords = []        # 20-39
    very_weak_passwords = []   # < 20
    
    total_score = 0
    
    for pwd in user_passwords:
        # Calculer le score pour ce mot de passe
        password_text = pwd. get('password', '')
        score = calculate_password_strength(password_text)
        label, class_name = get_password_strength_label(score)
        
        # Ajouter les données d'analyse au mot de passe
        pwd['strength_score'] = score
        pwd['strength_label'] = label
        pwd['strength_class'] = class_name
        
        total_score += score
        
        # Classer par force
        if score >= 60:
            strong_passwords.append(pwd)
        elif score >= 40:
            medium_passwords.append(pwd)
        elif score >= 20:
            weak_passwords.append(pwd)
        else:
            very_weak_passwords.append(pwd)
    
    # Calculer le score global
    overall_score = total_score // len(user_passwords) if user_passwords else 0
    
    # Générer des recommandations personnalisées
    recommendations = []
    
    if very_weak_passwords:
        recommendations.append(f"Remplacez {len(very_weak_passwords)} mot(s) de passe très faible(s)")
    
    if weak_passwords:
        recommendations.append(f"Améliorez {len(weak_passwords)} mot(s) de passe faible(s)")
    
    if len(strong_passwords) < len(user_passwords) * 0.7:
        recommendations. append("Visez au moins 70% de mots de passe forts")
    
    # Vérifier des critères spécifiques
    short_passwords = [p for p in user_passwords if len(p. get('password', '')) < 12]
    if short_passwords:
        recommendations.append(f"Allongez {len(short_passwords)} mot(s) de passe (minimum 12 caractères)")
    
    no_symbols = [p for p in user_passwords if not any(c in "!@#$%^&*(),.?\":{}|<>" for c in p.get('password', ''))]
    if no_symbols:
        recommendations.append("Ajoutez des caractères spéciaux à vos mots de passe")
    
    if not recommendations:
        recommendations. append("Excellente sécurité !  Continuez ainsi.")
    
    return {
        'total': len(user_passwords),
        'strong': strong_passwords,
        'medium': medium_passwords, 
        'weak': weak_passwords,
        'very_weak': very_weak_passwords,
        'overall_score': overall_score,
        'recommendations': recommendations
    }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register. html')
    
    username = request.form. get('username', '').strip()
    email = request.form. get('email', '').strip(). lower()
    password = request.form. get('password', '')
    confirm_password = request.form. get('confirm_password', '')
    
    if not username or not email or not password or not confirm_password:
        flash('Tous les champs sont obligatoires', 'error')
        return render_template('register.html')
    
    if password != confirm_password:
        flash('Les mots de passe ne correspondent pas', 'error')
        return render_template('register.html')
    
    try:
        success, message = storage.add_user(username, email, password)
        if success:
            flash(f'Compte créé avec succès!  {message}', 'success')
            return redirect(url_for('login'))
        else:
            flash(message, 'error')
            return render_template('register.html')
    except Exception as e:
        flash('Erreur lors de la création du compte', 'error')
        print(f"Erreur: {e}")
        return render_template('register. html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', ''). strip()
        password = request.form. get('password', '')
        
        if not username or not password:
            flash('Nom d\'utilisateur et mot de passe requis', 'error')
            return render_template('login. html')
        
        success, user_key = storage.authenticate_user(username, password)
        
        if success:
            session['user'] = user_key
            flash(f'Connexion réussie!  Bienvenue {user_key}', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Identifiants incorrects', 'error')
    
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))

    passwords_data = storage.load_passwords()
    user_passwords = passwords_data.get(session['user'], [])
    user_info = storage.get_user_info(session['user'])

    # Calculer score & labels pour chaque mot de passe (important)
    for p in user_passwords:
        pwd_text = p.get('password', '') or ''
        score = calculate_password_strength(pwd_text)
        label, css = get_password_strength_label(score)
        p['strength_score'] = score
        p['strength_label'] = label
        p['strength_class'] = css

    security_analysis = analyze_user_passwords(user_passwords)  # votre fonction existante
    return render_template('dashboard.html',
                           passwords=user_passwords,
                           user_info=user_info,
                           security_analysis=security_analysis)

# --- Nouvel endpoint : proposer un mot de passe amélioré pour un mot de passe donné ---
def generate_suggestion(length=16, need_upper=True, need_lower=True, need_digit=True, need_symbol=True):
    # construit un mot de passe qui respecte les flags passés
    pools = []
    if need_upper: pools.append(string.ascii_uppercase)
    if need_lower: pools.append(string.ascii_lowercase)
    if need_digit: pools.append(string.digits)
    if need_symbol: pools.append("!@#$%^&*()-_+=[]{}<>?")

    # au moins un de chaque type demandé
    res = []
    for pool in pools:
        res.append(secrets.choice(pool))

    # remplir le reste
    all_chars = "".join(pools) if pools else string.ascii_letters + string.digits + "!@#$%^&*"
    while len(res) < length:
        res.append(secrets.choice(all_chars))

    # mélanger et retourner
    secrets.SystemRandom().shuffle(res)
    return "".join(res)

@app.route('/suggest_password/<int:password_id>')
def suggest_password(password_id):
    if 'user' not in session:
        return jsonify({'error': 'Non autorisé'}), 401

    passwords_data = storage.load_passwords()
    user_passwords = passwords_data.get(session['user'], [])

    entry = next((p for p in user_passwords if p.get('id') == password_id), None)
    if not entry:
        return jsonify({'error': 'Mot de passe introuvable'}), 404

    pwd = entry.get('password', '') or ''
    score = calculate_password_strength(pwd)
    details = {
        'length': len(pwd),
        'has_upper': any(c.isupper() for c in pwd),
        'has_lower': any(c.islower() for c in pwd),
        'has_digits': any(c.isdigit() for c in pwd),
        'has_symbols': any(c in "!@#$%^&*(),.?\":{}|<>" for c in pwd)
    }

    # On recommande au moins 12 caractères
    desired_length = max(12, details['length'] + 4)

    # Déterminer ce qui manque
    need_upper = not details['has_upper']
    need_lower = not details['has_lower']
    need_digit = not details['has_digits']
    need_symbol = not details['has_symbols']

    suggestion = generate_suggestion(length=desired_length,
                                     need_upper=need_upper or True,  # garder mix pour robustesse
                                     need_lower=need_lower or True,
                                     need_digit=need_digit or True,
                                     need_symbol=need_symbol or True)

    # Renvoie la suggestion + ce qu'il manque
    missing = []
    if need_upper: missing.append("lettres majuscules")
    if need_lower: missing.append("lettres minuscules")
    if need_digit: missing.append("chiffres")
    if need_symbol: missing.append("caractères spéciaux")
    if details['length'] < 12: missing.append("longueur >= 12")

    return jsonify({
        'suggestion': suggestion,
        'missing': missing,
        'desired_length': desired_length
    })

@app.route('/add_password', methods=['GET', 'POST'])
def add_password():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    if request. method == 'POST':
        site = request.form.get('site', ''). strip()
        username = request.form. get('username', '').strip()
        password = request.form.get('password', '')
        notes = request.form. get('notes', '').strip()
        
        if not site or not username or not password:
            flash('Site, nom d\'utilisateur et mot de passe sont obligatoires', 'error')
            return render_template('password_form.html')
        
        try:
            passwords_data = storage. load_passwords()
            
            if session['user'] not in passwords_data:
                passwords_data[session['user']] = []
            
            # Générer un ID unique
            password_id = len(passwords_data[session['user']]) + 1
            
            # Créer l'entrée
            password_entry = {
                'id': password_id,
                'site': site,
                'username': username,
                'password': password,
                'notes': notes,
                'created_at': datetime. now().isoformat(),
                'updated_at': datetime. now().isoformat()
            }
            
            passwords_data[session['user']].append(password_entry)
            storage.save_passwords(passwords_data)
            
            flash('Mot de passe ajouté avec succès!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            flash('Erreur lors de l\'ajout du mot de passe', 'error')
            print(f"Erreur: {e}")
            return render_template('password_form.html')
    
    return render_template('password_form.html', editing=False)

@app. route('/edit_password/<int:password_id>', methods=['GET', 'POST'])
def edit_password(password_id):
    if 'user' not in session:
        return redirect(url_for('login'))
    
    passwords_data = storage. load_passwords()
    user_passwords = passwords_data.get(session['user'], [])
    
    password_to_edit = None
    for pwd in user_passwords:
        if pwd. get('id') == password_id:
            password_to_edit = pwd
            break
    
    if not password_to_edit:
        flash('Mot de passe introuvable', 'error')
        return redirect(url_for('dashboard'))
    
    if request. method == 'POST':
        site = request.form.get('site', ''). strip()
        username = request.form. get('username', '').strip()
        password = request.form.get('password', '')
        notes = request.form.get('notes', ''). strip()
        
        if not site or not username or not password:
            flash('Site, nom d\'utilisateur et mot de passe sont obligatoires', 'error')
            return render_template('password_form.html', editing=True, password=password_to_edit)
        
        try:
            for pwd in user_passwords:
                if pwd.get('id') == password_id:
                    pwd. update({
                        'site': site,
                        'username': username,
                        'password': password,
                        'notes': notes,
                        'updated_at': datetime.now().isoformat()
                    })
                    break
            
            storage.save_passwords(passwords_data)
            flash('Mot de passe modifié avec succès! ', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            flash('Erreur lors de la modification', 'error')
            print(f"Erreur: {e}")
    
    return render_template('password_form.html', editing=True, password=password_to_edit)

@app.route('/delete_password/<int:password_id>', methods=['POST'])
def delete_password(password_id):
    if 'user' not in session:
        return redirect(url_for('login'))
    
    try:
        passwords_data = storage.load_passwords()
        user_passwords = passwords_data.get(session['user'], [])
        
        # Supprimer le mot de passe
        passwords_data[session['user']] = [
            pwd for pwd in user_passwords if pwd.get('id') != password_id
        ]
        
        storage.save_passwords(passwords_data)
        flash('Mot de passe supprimé avec succès!', 'success')
        
    except Exception as e:
        flash('Erreur lors de la suppression', 'error')
        print(f"Erreur: {e}")
    
    return redirect(url_for('dashboard'))

@app.route('/analyze_password/<int:password_id>')
def analyze_password(password_id):
    if 'user' not in session:
        return jsonify({'error': 'Non autorisé'}), 401
    
    passwords_data = storage. load_passwords()
    user_passwords = passwords_data.get(session['user'], [])
    
    password_entry = next((p for p in user_passwords if p.get('id') == password_id), None)
    
    if not password_entry:
        return jsonify({'error': 'Mot de passe introuvable'}), 404
    
    password_text = password_entry. get('password', '')
    score = calculate_password_strength(password_text)
    label, class_name = get_password_strength_label(score)
    
    # Analyse détaillée
    analysis = {
        'score': score,
        'label': label,
        'class': class_name,
        'details': {
            'length': len(password_text),
            'has_lower': any(c. islower() for c in password_text),
            'has_upper': any(c.isupper() for c in password_text),
            'has_digits': any(c. isdigit() for c in password_text),
            'has_symbols': any(c in "!@#$%^&*(),.?\":{}|<>" for c in password_text),
        },
        'recommendations': []
    }
    
    # Recommandations spécifiques
    if analysis['details']['length'] < 12:
        analysis['recommendations'].append("Augmentez la longueur à au moins 12 caractères")
    if not analysis['details']['has_upper']:
        analysis['recommendations'].append("Ajoutez des lettres majuscules")
    if not analysis['details']['has_lower']:
        analysis['recommendations'].append("Ajoutez des lettres minuscules")
    if not analysis['details']['has_digits']:
        analysis['recommendations'].append("Ajoutez des chiffres")
    if not analysis['details']['has_symbols']:
        analysis['recommendations'].append("Ajoutez des caractères spéciaux (! @#$%^&*)")
    
    return jsonify(analysis)

@app.route('/security_overview')
def security_overview():
    if 'user' not in session:
        return jsonify({'error': 'Non autorisé'}), 401
    
    passwords_data = storage.load_passwords()
    user_passwords = passwords_data.get(session['user'], [])
    
    security_analysis = analyze_user_passwords(user_passwords)
    
    return jsonify(security_analysis)

@app.route('/generate_password')
def generate_password():
    length = int(request.args. get('length', 12))
    include_symbols = request.args. get('symbols', 'true') == 'true'
    
    characters = string.ascii_letters + string.digits
    if include_symbols:
        characters += "!@#$%^&*(),. ?\":{}|<>"
    
    password = ''.join(secrets.choice(characters) for _ in range(length))
    return jsonify({'password': password})

@app.route('/logout')
def logout():
    session.pop('user', None)
    flash('Déconnexion réussie', 'info')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app. run(debug=True)
    