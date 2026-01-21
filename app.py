from flask import Flask, render_template, request, redirect, url_for, flash
from flask_pymongo import PyMongo
from flask_bcrypt import Bcrypt
from flask_login import (
    LoginManager, UserMixin,
    login_user, logout_user,
    login_required, current_user
)
from flask_mail import Mail, Message
from bson.objectid import ObjectId
from config import Config
from datetime import datetime
from itsdangerous import URLSafeTimedSerializer

app = Flask(__name__)
app.config.from_object(Config)

mongo = PyMongo(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

# Setup Mail
mail = Mail(app)
s = URLSafeTimedSerializer(app.config['SECRET_KEY'])

# ---------------- USER CLASS ----------------
class User(UserMixin):
    def __init__(self, user):
        self.id = str(user["_id"])
        self.email = user["email"]
        self.first_name = user["first_name"]

@login_manager.user_loader
def load_user(user_id):
    user = mongo.db.users.find_one({"_id": ObjectId(user_id)})
    return User(user) if user else None

# ---------------- ROUTES ----------------
@app.route("/")
def home():
    return redirect(url_for("login"))

# -------- SIGNUP --------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        email = request.form["email"].lower()
        if mongo.db.users.find_one({"email": email}):
            flash("Email already exists", "danger")
            return redirect(url_for("signup"))

        hashed_password = bcrypt.generate_password_hash(
            request.form["password"]
        ).decode("utf-8")

        user_data = {
            "first_name": request.form["first_name"],
            "last_name": request.form["last_name"],
            "email": email,
            "phone": request.form["phone"],
            "dob": request.form["dob"],
            "gender": request.form["gender"],
            "address": request.form["address"],
            "password": hashed_password,
            "is_verified": False,
            "created_at": datetime.utcnow()
        }

        mongo.db.users.insert_one(user_data)

        # Send verification email
        token = s.dumps(email, salt='email-confirm')
        link = url_for('verify_email', token=token, _external=True)
        msg = Message('Verify Your Email', sender=app.config['MAIL_USERNAME'], recipients=[email])
        msg.body = f'Hi {request.form["first_name"]}, click to verify your email: {link}'
        mail.send(msg)

        flash("Signup successful! Please check your email to verify your account.", "success")
        return redirect(url_for("login"))

    return render_template("signup.html")

# -------- EMAIL VERIFICATION --------
@app.route("/verify_email/<token>")
def verify_email(token):
    try:
        email = s.loads(token, salt='email-confirm', max_age=3600)  # 1 hour expiry
        mongo.db.users.update_one({"email": email}, {"$set": {"is_verified": True}})
        flash("Email verified successfully! You can now login.", "success")
    except:
        flash("Verification link is invalid or expired.", "danger")
    return redirect(url_for("login"))

# -------- LOGIN --------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].lower()
        password = request.form["password"]
        user = mongo.db.users.find_one({"email": email})

        if not user:
            flash("Invalid email or password", "danger")
        elif not user.get("is_verified"):
            flash("Please verify your email first.", "warning")
        elif bcrypt.check_password_hash(user["password"], password):
            login_user(User(user))
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid email or password", "danger")

    return render_template("login.html")

# -------- DASHBOARD --------
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)

# -------- LOGOUT --------
@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out successfully", "info")
    return redirect(url_for("login"))

# -------- FORGOT PASSWORD (guidance only) --------
@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"].lower()
        user = mongo.db.users.find_one({"email": email})
        if user:
            # Optional: send guidance email to login and use change password
            link = url_for('login', _external=True)
            msg = Message('Change Your Password', sender=app.config['MAIL_USERNAME'], recipients=[email])
            msg.body = f'Hi, please login and change your password from your account settings: {link}'
            mail.send(msg)
            flash("Instructions sent to your email to change password after login.", "info")
        else:
            flash("Email not found.", "danger")
    return render_template("forgot_password.html")

# -------- CHANGE PASSWORD (login required) --------
@app.route("/change_password", methods=["GET", "POST"])
@login_required
def change_password():
    if request.method == "POST":
        current_password = request.form["current_password"]
        new_password = request.form["new_password"]
        confirm_password = request.form["confirm_password"]

        if new_password != confirm_password:
            flash("New password and confirm password do not match", "danger")
            return redirect(url_for("change_password"))

        user = mongo.db.users.find_one({"_id": ObjectId(current_user.id)})

        if not bcrypt.check_password_hash(user["password"], current_password):
            flash("Current password is incorrect", "danger")
            return redirect(url_for("change_password"))

        hashed = bcrypt.generate_password_hash(new_password).decode("utf-8")
        mongo.db.users.update_one(
            {"_id": ObjectId(current_user.id)},
            {"$set": {"password": hashed}}
        )

        flash("Password changed successfully", "success")
        return redirect(url_for("dashboard"))

    return render_template("change_password.html")

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
