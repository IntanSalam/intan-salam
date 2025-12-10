import os
import secrets
from datetime import datetime

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user, UserMixin
)
from flask_bcrypt import Bcrypt
import pyotp

# =========================================
#  APP & SECURITY CONFIG
# =========================================
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("PINKSHOP_SECRET", "ganti-ini-di-produksi")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///pinkshop_intan.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# cookie security (kalau pakai HTTPS, aktifkan secure flag)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["REMEMBER_COOKIE_HTTPONLY"] = True

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

# =========================================
#  CSRF PROTECTION
# =========================================
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]

@app.context_processor
def inject_csrf():
    return {"csrf_token": generate_csrf_token}

@app.before_request
def protect_csrf():
    if request.method in ("POST", "PUT", "DELETE"):
        token = session.get("_csrf_token", None)
        form_token = request.form.get("csrf_token")
        if not token or not form_token or token != form_token:
            abort(400, description="Invalid CSRF token")

# =========================================
#  DB MODELS
# =========================================
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username  = db.Column(db.String(40), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role      = db.Column(db.String(20), nullable=False, default="user")  # user/admin/superadmin
    mfa_secret = db.Column(db.String(32), nullable=True)
    mfa_enabled = db.Column(db.Boolean, default=False)

    def set_password(self, password: str):
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password: str) -> bool:
        return bcrypt.check_password_hash(self.password_hash, password)

    def get_totp(self):
        if not self.mfa_secret:
            self.mfa_secret = pyotp.random_base32()
            db.session.commit()
        return pyotp.TOTP(self.mfa_secret)


class Product(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name  = db.Column(db.String(80), nullable=False)
    price = db.Column(db.Integer, nullable=False)
    category  = db.Column(db.String(40), nullable=True)  # baju, sepatu, dll
    image_url = db.Column(db.String(255), nullable=True)
    description = db.Column(db.Text, nullable=True)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)
    total_amount = db.Column(db.Integer, nullable=False)
    items = db.relationship("OrderItem", backref="order", lazy=True)


class OrderItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    order_id      = db.Column(db.Integer, db.ForeignKey("order.id"), nullable=False)
    product_name  = db.Column(db.String(80), nullable=False)
    product_price = db.Column(db.Integer, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# =========================================
#  ROLE-BASED ACCESS DECORATOR
# =========================================
def require_role(*roles):
    from functools import wraps
    def wrapper(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not current_user.is_authenticated:
                return login_manager.unauthorized()
            if current_user.role not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return inner
    return wrapper
# =========================================
#  FIRST RUN: INIT DB + DEFAULT SUPERADMIN
#  (Flask 3.x friendly – pakai before_request + flag)
# =========================================
@app.before_request
def init_db():
    # Biar cuma dijalankan satu kali saja,
    # mirip before_first_request
    if getattr(app, "db_initialized", False):
        return

    app.db_initialized = True

    db.create_all()

    # --- Default superadmin ---
    if not User.query.filter_by(role="superadmin").first():
            sa = User(username="intanqueen")
            sa.set_password("pinkshop12345")
            sa.role = "superadmin"
            db.session.add(sa)
            db.session.commit()
            
    # --- Sample products awal ---
    if Product.query.count() == 0:
        sample_products = [
            Product(
                name="Blouse Pink Aesthetic",
                price=120000,
                category="baju",
                image_url="https://via.placeholder.com/300x200.png?text=Blouse+Pink",
                description="Blouse pink lembut cocok untuk OOTD."
            ),
            Product(
                name="Sneakers Putih Cute",
                price=250000,
                category="sepatu",
                image_url="https://via.placeholder.com/300x200.png?text=Sneakers+Putih",
                description="Sneakers putih nyaman untuk harian."
            ),
            Product(
                name="Sandal Santai Pastel",
                price=90000,
                category="sandal",
                image_url="https://via.placeholder.com/300x200.png?text=Sandal+Pastel",
                description="Sandal pastel empuk dan lucu."
            ),
        ]
        db.session.add_all(sample_products)
        db.session.commit()


# =========================================
#  HELPERS: CART & WISHLIST (SESSION)
# =========================================
def get_cart():
    return session.get("cart", [])

def save_cart(cart):
    session["cart"] = cart

def get_wishlist():
    return session.get("wishlist", [])

def save_wishlist(wl):
    session["wishlist"] = wl

# =========================================
#  ROUTES: PUBLIC
# =========================================
@app.route("/")
def index():
    return render_template("index.html")

# ---------- Register ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username  = request.form.get("username", "").strip()
        password  = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        if not (3 <= len(username) <= 20):
            flash("Username harus 3–20 karakter.", "danger")
            return redirect(url_for("register"))

        if password != password2:
            flash("Password dan konfirmasi tidak sama.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password minimal 8 karakter.", "danger")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username sudah dipakai.", "danger")
            return redirect(url_for("register"))

        u = User(username=username, role="user")
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        flash("Registrasi berhasil, silakan login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

# ---------- Login ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(password):
            flash("Username atau password salah.", "danger")
            return redirect(url_for("login"))

        # Kalau MFA aktif → redirect ke login_2fa
        if user.mfa_enabled:
            session["mfa_user_id"] = user.id
            return redirect(url_for("login_2fa"))

        login_user(user)
        flash("Berhasil login.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")

# ---------- Login 2FA (OTP) ----------
@app.route("/login-2fa", methods=["GET", "POST"])
def login_2fa():
    if "mfa_user_id" not in session:
        return redirect(url_for("login"))

    user = User.query.get(session["mfa_user_id"])
    if not user or not user.mfa_enabled:
        return redirect(url_for("login"))

    if request.method == "POST":
        otp_code = request.form.get("otp", "").strip()
        totp = user.get_totp()
        if not otp_code or not totp.verify(otp_code, valid_window=1):
            flash("Kode OTP salah.", "danger")
            return redirect(url_for("login_2fa"))

        login_user(user)
        session.pop("mfa_user_id", None)
        flash("Login dengan 2FA berhasil.", "success")
        return redirect(url_for("dashboard"))

    return render_template("login_2fa.html")

# ---------- Enable 2FA ----------
@app.route("/aktifkan-2fa", methods=["GET", "POST"])
@login_required
def aktifkan_2fa():
    user = current_user
    totp = user.get_totp()
    otp_contoh = totp.now()  # hanya contoh di layar

    if request.method == "POST":
        kode = request.form.get("otp", "").strip()
        if totp.verify(kode, valid_window=1):
            user.mfa_enabled = True
            db.session.commit()
            flash("2FA berhasil diaktifkan.", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Kode OTP salah.", "danger")

    return render_template("aktifkan_2fa.html", otp_contoh=otp_contoh)

# ---------- Logout ----------
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.pop("cart", None)
    session.pop("wishlist", None)
    flash("Berhasil logout.", "info")
    return redirect(url_for("index"))

# =========================================
#  DASHBOARD (ROLE-BASED VIEW)
# =========================================
@app.route("/dashboard")
@login_required
def dashboard():
    products = []
    cart = []
    total_price = 0
    orders = []

    if current_user.role == "user":
        q = request.args.get("search", "").strip()
        query = Product.query
        if q:
            query = query.filter(Product.name.ilike(f"%{q}%"))
        products = query.all()

        cart = get_cart()
        total_price = sum(item["price"] for item in cart)
        orders = (
            Order.query
            .filter_by(user_id=current_user.id)
            .order_by(Order.created_at.desc())
            .all()
        )

    return render_template(
        "dashboard.html",
        user=current_user,
        products=products,
        cart=cart,
        total_price=total_price,
        orders=orders,
        wishlist=get_wishlist()
    )

# =========================================
#  SHOP ACTIONS (USER)
# =========================================
@app.route("/product/<int:product_id>")
@login_required
def product_detail(product_id):
    p = Product.query.get_or_404(product_id)
    return render_template("secret.html", product=p)  # pakai secret.html sebagai detail

@app.route("/cart/add/<int:product_id>", methods=["POST"])
@login_required
def cart_add(product_id):
    if current_user.role != "user":
        abort(403)
    p = Product.query.get_or_404(product_id)
    cart = get_cart()
    cart.append({"id": p.id, "name": p.name, "price": p.price})
    save_cart(cart)
    flash("Produk masuk keranjang.", "success")
    return redirect(url_for("dashboard"))

@app.route("/cart/clear", methods=["POST"])
@login_required
def cart_clear():
    if current_user.role != "user":
        abort(403)
    save_cart([])
    flash("Keranjang dikosongkan.", "info")
    return redirect(url_for("dashboard"))

@app.route("/wishlist/toggle/<int:product_id>", methods=["POST"])
@login_required
def wishlist_toggle(product_id):
    if current_user.role != "user":
        abort(403)
    p = Product.query.get_or_404(product_id)
    wl = get_wishlist()
    ids = [i["id"] for i in wl]
    if p.id in ids:
        wl = [i for i in wl if i["id"] != p.id]
        flash("Produk dihapus dari wishlist.", "info")
    else:
        wl.append({"id": p.id, "name": p.name, "price": p.price})
        flash("Produk ditambahkan ke wishlist.", "success")
    save_wishlist(wl)
    return redirect(url_for("dashboard"))

@app.route("/checkout", methods=["POST"])
@login_required
def checkout():
    if current_user.role != "user":
        abort(403)
    cart = get_cart()
    if not cart:
        flash("Keranjang masih kosong.", "warning")
        return redirect(url_for("dashboard"))

    total = sum(item["price"] for item in cart)
    order = Order(user_id=current_user.id, total_amount=total)
    db.session.add(order)
    db.session.flush()

    for item in cart:
        oi = OrderItem(
            order_id=order.id,
            product_name=item["name"],
            product_price=item["price"],
        )
        db.session.add(oi)
    db.session.commit()
    save_cart([])

    flash("Checkout berhasil.", "success")
    return redirect(url_for("dashboard"))

# =========================================
#  ADMIN & SUPERADMIN PANEL
# =========================================
@app.route("/overlord")
@login_required
@require_role("superadmin")
def overlord():
    return render_template("overlord.html")

@app.route("/admin/secret")
@login_required
@require_role("admin", "superadmin")
def secret():
    return render_template("secret.html", user=current_user)

# =========================================
#  ADMIN: KELOLA PRODUK
# =========================================
@app.route("/admin/products")
@login_required
@require_role("admin", "superadmin")
def admin_products():
    products = Product.query.all()
    return render_template("admin_products.html", products=products)

@app.route("/admin/users")
@login_required
@require_role("superadmin")
def admin_users():
    page = request.args.get("page", 1, type=int)
    search = request.args.get("search", "").strip()
    query = User.query
    if search:
        query = query.filter(User.username.ilike(f"%{search}%"))
    pagination = query.order_by(User.id.asc()).paginate(page=page, per_page=10)
    items = [{"id": u.id, "username": u.username, "role": u.role} for u in pagination.items]
    columns = ["id", "username", "role"]
    return render_template(
        "lihat_table.html",
        table_name="users",
        columns=columns,
        items=items,
        pagination=pagination,
        search_query=search
    )

@app.route("/ad" \
"min/users/<int:user_id>/edit-role", methods=["GET", "POST"])
@login_required
@require_role("superadmin")
def edit_role(user_id):
    u = User.query.get_or_404(user_id)
    if request.method == "POST":
        role = request.form.get("role")
        if role not in ("user", "admin", "superadmin"):
            flash("Role tidak valid.", "danger")
            return redirect(url_for("edit_role", user_id=user_id))
        u.role = role
        db.session.commit()
        flash("Role berhasil diupdate.", "success")
        return redirect(url_for("admin_users"))
    return render_template("edit_role.html", user=u)

if __name__ == "__main__":
    app.run(debug=True)
