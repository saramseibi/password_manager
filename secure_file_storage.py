import hashlib
import json
import os
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

class SecureFileStorage:
    def __init__(self, master_key="default_master_key"):
        self.users_file = "users_encrypted.dat"
        self.passwords_file = "passwords_encrypted.dat"
        self.master_key = master_key
        self.fernet = self._create_cipher()
    
    def _create_cipher(self):
        """Créer le cipher de chiffrement à partir de la clé maître"""
        # Utiliser SHA256 pour dériver une clé de chiffrement
        key_bytes = hashlib.sha256(self.master_key.encode()).digest()
        # Convertir en clé Fernet
        key = base64.urlsafe_b64encode(key_bytes)
        return Fernet(key)
    
    def _encrypt_data(self, data):
        """Chiffrer les données avec SHA256 + Fernet"""
        json_data = json.dumps(data, indent=2).encode()
        return self.fernet.encrypt(json_data)
    
    def _decrypt_data(self, encrypted_data):
        """Déchiffrer les données"""
        try:
            decrypted_data = self.fernet.decrypt(encrypted_data)
            return json.loads(decrypted_data.decode())
        except:
            return {}
    
    def hash_password(self, password):
        """Hacher le mot de passe avec SHA256 + sel"""
        # Générer un sel unique
        salt = os.urandom(32)  # 32 bytes de sel aléatoire
        
        # Hacher avec SHA256
        pwd_hash = hashlib.pbkdf2_hmac('sha256', 
                                       password.encode('utf-8'), 
                                       salt, 
                                       100000)  # 100k itérations
        
        # Retourner sel + hash encodés
        return base64.b64encode(salt + pwd_hash).decode()
    
    def verify_password(self, password, hashed_password):
        """Vérifier un mot de passe haché"""
        try:
            # Décoder le hash stocké
            decoded = base64.b64decode(hashed_password.encode())
            salt = decoded[:32]  # Les 32 premiers bytes sont le sel
            stored_hash = decoded[32:]  # Le reste est le hash
            
            # Hacher le mot de passe fourni avec le même sel
            pwd_hash = hashlib.pbkdf2_hmac('sha256',
                                           password.encode('utf-8'),
                                           salt,
                                           100000)
            
            # Comparer les hashs
            return pwd_hash == stored_hash
        except:
            return False
    
    def load_users(self):
        """Charger les utilisateurs depuis le fichier chiffré"""
        if not os.path.exists(self.users_file):
            return {}
        
        try:
            with open(self.users_file, 'rb') as f:
                encrypted_data = f.read()
            return self._decrypt_data(encrypted_data)
        except:
            return {}
    
    def save_users(self, users_data):
        """Sauvegarder les utilisateurs dans un fichier chiffré"""
        encrypted_data = self._encrypt_data(users_data)
        with open(self.users_file, 'wb') as f:
            f.write(encrypted_data)
    
    def load_passwords(self):
        """Charger les mots de passe depuis le fichier chiffré"""
        if not os.path.exists(self.passwords_file):
            return {}
        
        try:
            with open(self.passwords_file, 'rb') as f:
                encrypted_data = f.read()
            return self._decrypt_data(encrypted_data)
        except:
            return {}
    
    def save_passwords(self, passwords_data):
        """Sauvegarder les mots de passe dans un fichier chiffré"""
        encrypted_data = self._encrypt_data(passwords_data)
        with open(self.passwords_file, 'wb') as f:
            f.write(encrypted_data)
    
    def add_user(self, username, email, password):
        """Ajouter un nouvel utilisateur"""
        users = self.load_users()
        
        # Vérifier si l'utilisateur existe
        if username.lower() in [u.lower() for u in users.keys()]:
            return False, "Nom d'utilisateur déjà utilisé"
        
        # Vérifier si l'email existe
        for user_data in users.values():
            if user_data.get('email', '').lower() == email.lower():
                return False, "Email déjà utilisé"
        
        # Hacher le mot de passe avec SHA256
        hashed_password = self.hash_password(password)
        
        # Ajouter l'utilisateur
        users[username] = {
            'email': email,
            'password_hash': hashed_password,
            'created_at': datetime.now().isoformat(),
            'last_login': None,
            'is_active': True,
            'security_score': self._calculate_password_strength(password)
        }
        
        # Sauvegarder
        self.save_users(users)
        
        # Initialiser les mots de passe de l'utilisateur
        passwords = self.load_passwords()
        passwords[username] = []
        self.save_passwords(passwords)
        
        return True, "Utilisateur créé avec succès"
    
    def authenticate_user(self, username, password):
        """Authentifier un utilisateur"""
        users = self.load_users()
        
        # Chercher l'utilisateur (insensible à la casse)
        user_key = None
        for key in users.keys():
            if key.lower() == username.lower():
                user_key = key
                break
        
        if not user_key:
            return False, None
        
        user_data = users[user_key]
        
        # Vérifier le mot de passe avec SHA256
        if self.verify_password(password, user_data['password_hash']):
            # Mettre à jour la dernière connexion
            users[user_key]['last_login'] = datetime.now().isoformat()
            self.save_users(users)
            return True, user_key
        
        return False, None
    
    def _calculate_password_strength(self, password):
        """Calculer la force du mot de passe (0-100)"""
        score = 0
        
        if len(password) >= 8: score += 25
        if any(c.islower() for c in password): score += 25
        if any(c.isupper() for c in password): score += 25
        if any(c.isdigit() for c in password): score += 12.5
        if any(c in "!@#$%^&*(),.?\":{}|<>" for c in password): score += 12.5
        
        return min(score, 100)
    
    def get_user_info(self, username):
        """Obtenir les informations d'un utilisateur"""
        users = self.load_users()
        return users.get(username, None)
    
    def backup_data(self, backup_file):
        """Créer une sauvegarde des données"""
        users = self.load_users()
        passwords = self.load_passwords()
        
        backup_data = {
            'users': users,
            'passwords': passwords,
            'backup_date': datetime.now().isoformat(),
            'version': '1.0'
        }
        
        # Chiffrer la sauvegarde
        encrypted_backup = self._encrypt_data(backup_data)
        
        with open(backup_file, 'wb') as f:
            f.write(encrypted_backup)
        
        return True