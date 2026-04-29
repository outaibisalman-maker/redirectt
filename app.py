from flask import Flask, render_template, request, redirect, session, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os
import json
import urllib.request

app = Flask(__name__)
app.secret_key = "supersecretkey"
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///gateway.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# --- Models ---
class Setting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(50), unique=True, nullable=False)
    value = db.Column(db.String(500), nullable=False)

class BotLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_agent = db.Column(db.String(500), nullable=False)
    ip = db.Column(db.String(100))
    region = db.Column(db.String(100))
    device = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    method_blocked = db.Column(db.String(50))

class VisitorLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(100))
    region = db.Column(db.String(100))
    device = db.Column(db.String(50))
    user_agent = db.Column(db.String(500))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class BannedIP(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(100), unique=True, nullable=False)
    target_url = db.Column(db.String(500), nullable=False)
    reason = db.Column(db.String(200))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

class VisitorStat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    total_humans = db.Column(db.Integer, default=0)

# --- Database Initialization ---
with app.app_context():
    db.create_all()
    # Helper to add settings
    def add_setting(key, value):
        if not Setting.query.filter_by(key=key).first():
            db.session.add(Setting(key=key, value=value))
    
    add_setting('destination_url', 'https://www.google.com')
    add_setting('admin_password', 'admin123')
    
    if not VisitorStat.query.first():
        db.session.add(VisitorStat(total_humans=0))
    db.session.commit()

# --- Helpers ---
def get_settings():
    settings = Setting.query.all()
    return {s.key: s.value for s in settings}

def get_visitor_info(ua, ip):
    device = "PC / Desktop"
    ua_lower = ua.lower()
    if "iphone" in ua_lower:
        device = "iPhone"
    elif "android" in ua_lower:
        device = "Android"
    elif "ipad" in ua_lower:
        device = "iPad"
    
    region = "Local Network"
    if ip and ip not in ['127.0.0.1', '::1']:
        try:
            with urllib.request.urlopen(f"http://ip-api.com/json/{ip}?fields=status,country,city") as response:
                data = json.loads(response.read().decode())
                if data.get('status') == 'success':
                    region = f"{data.get('city')}, {data.get('country')}"
                else:
                    region = "Unknown"
        except:
            region = "Geo API Error"
    
    return device, region

def is_bot(ua):
    bot_keywords = [
        'python', 'curl', 'wget', 'go-http', 'java', 'libwww', 'httpclient', # Tools
        'googlebot', 'bingbot', 'yandexbot', 'baiduspider', 'slurp', 'duckduckbot', 'ia_archiver', # Search Engines
        'facebot', 'facebookexternalhit', 'twitterbot', 'applebot', 'icloud', 'semrush', 'ahrefs', 'dotbot' # Social/SEO/Services
    ]
    ua_lower = ua.lower()
    return any(keyword in ua_lower for keyword in bot_keywords)

# --- Routes ---
@app.route('/')
@app.route('/<path:subpath>')
def index(subpath=None):
    return render_template('index.html')

@app.route('/verify', methods=['POST'])
def verify():
    honeypot = request.form.get('website_url')
    user_agent = request.headers.get('User-Agent', '')
    ip = request.environ.get('HTTP_X_FORWARDED_FOR', request.remote_addr)
    if ip and ',' in ip:
        ip = ip.split(',')[0].strip()

    banned = BannedIP.query.filter_by(ip=ip).first()
    if banned:
        return redirect(banned.target_url)

    device, region = get_visitor_info(user_agent, ip)

    if honeypot:
        log = BotLog(user_agent=user_agent, ip=ip, region=region, device=device, method_blocked="Honeypot")
        db.session.add(log)
        db.session.commit()
        return redirect("https://fr.wikipedia.org")

    if is_bot(user_agent):
        log = BotLog(user_agent=user_agent, ip=ip, region=region, device=device, method_blocked="User-Agent")
        db.session.add(log)
        db.session.commit()
        return redirect("https://fr.wikipedia.org")

    stat = VisitorStat.query.first()
    stat.total_humans += 1
    v_log = VisitorLog(ip=ip, region=region, device=device, user_agent=user_agent)
    db.session.add(v_log)
    dest_url = Setting.query.filter_by(key='destination_url').first().value
    db.session.commit()
    return redirect(dest_url)

# --- Admin Panel ---
@app.route('/admin', methods=['GET', 'POST'])
def admin():
    if request.method == 'POST' and 'password' in request.form:
        pwd = request.form.get('password')
        admin_pwd = Setting.query.filter_by(key='admin_password').first().value
        if pwd == admin_pwd:
            session['logged_in'] = True
        else:
            flash("Invalid Password")

    if not session.get('logged_in'):
        return render_template('admin_login.html')

    # Update Settings
    if request.method == 'POST' and 'update_settings' in request.form:
        for key in ['destination_url']:
            if key in request.form:
                setting = Setting.query.filter_by(key=key).first()
                setting.value = request.form.get(key)
        db.session.commit()
        flash("Paramètres mis à jour avec succès !")

    stats = VisitorStat.query.first()
    bot_logs = BotLog.query.order_by(BotLog.timestamp.desc()).limit(50).all()
    human_logs = VisitorLog.query.order_by(VisitorLog.timestamp.desc()).limit(50).all()
    banned_ips = BannedIP.query.order_by(BannedIP.timestamp.desc()).all()
    settings = get_settings()

    return render_template('admin.html', 
                           stats=stats, 
                           bot_logs=bot_logs, 
                           human_logs=human_logs, 
                           banned_ips=banned_ips, 
                           settings=settings)

@app.route('/admin/ban', methods=['POST'])
def ban_ip():
    if not session.get('logged_in'): return redirect(url_for('admin'))
    ip = request.form.get('ip')
    target_url = request.form.get('target_url', 'https://fr.wikipedia.org')
    reason = request.form.get('reason', 'Manuel')
    
    if not BannedIP.query.filter_by(ip=ip).first():
        new_ban = BannedIP(ip=ip, target_url=target_url, reason=reason)
        db.session.add(new_ban)
        db.session.commit()
        flash(f"IP {ip} bannie !")
    return redirect(url_for('admin'))

@app.route('/admin/unban/<int:ban_id>')
def unban_ip(ban_id):
    if not session.get('logged_in'): return redirect(url_for('admin'))
    ban = BannedIP.query.get_or_404(ban_id)
    db.session.delete(ban)
    db.session.commit()
    flash("IP débannie.")
    return redirect(url_for('admin'))

@app.route('/admin/clear_logs', methods=['POST'])
def clear_all_logs():
    if not session.get('logged_in'): return redirect(url_for('admin'))
    
    try:
        # Clear Logs
        BotLog.query.delete()
        VisitorLog.query.delete()
        
        # Reset Stats
        stat = VisitorStat.query.first()
        if stat:
            stat.total_humans = 0
            
        db.session.commit()
        flash("Toutes les statistiques et les logs ont été réinitialisés.")
    except Exception as e:
        db.session.rollback()
        flash(f"Erreur lors de la réinitialisation : {str(e)}")
        
    return redirect(url_for('admin'))

@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('admin'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
