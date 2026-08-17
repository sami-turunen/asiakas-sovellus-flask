import os
import re
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_mysqldb import MySQL
from flask_talisman import Talisman
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Security Headers & Policy Setup
Talisman(
    app,
    force_https=False,
    content_security_policy={
        'default-src': '\'self\'',
        'script-src': '\'self\'',
        'style-src': '\'self\'',
        'object-src': '\'none\'',
        'base-uri': '\'self\'',
        'frame-ancestors': '\'self\'',
        'form-action': '\'self\''
    },
    frame_options="SAMEORIGIN"
)

# Application Configuration
app.secret_key = os.getenv("SECRET_KEY", "dev-key")

app.config["MYSQL_HOST"] = os.getenv("MYSQL_HOST")
app.config["MYSQL_USER"] = os.getenv("MYSQL_USER")
app.config["MYSQL_PASSWORD"] = os.getenv("MYSQL_PASSWORD")
app.config["MYSQL_DB"] = os.getenv("MYSQL_DB")
app.config["MYSQL_CURSORCLASS"] = "DictCursor"

# Cookie Security Flags
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

mysql = MySQL(app)

ph = PasswordHasher()
cipher = Fernet(os.getenv("FIELD_ENCRYPTION_KEY"))

def encrypt_value(value):
    if value is None or value == "":
        return None
    return cipher.encrypt(value.encode()).decode()

def decrypt_value(value):
    if value is None or value == "":
        return ""
    return cipher.decrypt(value.encode()).decode()


def validoi_asiakaslomake(form):
    virheet = []

    etunimi = form.get("etunimi", "").strip()
    sukunimi = form.get("sukunimi", "").strip()
    sahkoposti = form.get("sahkoposti", "").strip()
    postinumero = form.get("postinumero", "").strip()

    if not etunimi:
        virheet.append("Etunimi on pakollinen.")
    if not sukunimi:
        virheet.append("Sukunimi on pakollinen.")

    if sahkoposti and not re.match(r"^[^@]+@[^@]+\.[^@]+$", sahkoposti):
        virheet.append("Sähköpostiosoite ei ole oikeassa muodossa.")

    if postinumero and not postinumero.isdigit():
        virheet.append("Postinumero saa sisältää vain numeroita.")

    return virheet


@app.route("/")
def index():
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM ASIAKAS ORDER BY id DESC")
    asiakkaat = cur.fetchall()
    cur.close()
    for a in asiakkaat:
        a["sahkoposti"] = decrypt_value(a["sahkoposti"]) if a["sahkoposti"] else ""
        a["puhelin"] = decrypt_value(a["puhelin"]) if a["puhelin"] else ""
        a["katuosoite"] = decrypt_value(a["katuosoite"]) if a["katuosoite"] else ""
        a["postinumero"] = decrypt_value(a["postinumero"]) if a["postinumero"] else ""
        a["postitoimipaikka"] = decrypt_value(a["postitoimipaikka"]) if a["postitoimipaikka"] else ""
    return render_template("index.html", asiakkaat=asiakkaat)


@app.route("/uusi", methods=["GET", "POST"])
def uusi_asiakas():
    if request.method == "POST":
        etunimi = request.form["etunimi"].strip()
        sukunimi = request.form["sukunimi"].strip()
        sahkoposti = request.form["sahkoposti"].strip()
        puhelin = request.form["puhelin"].strip()
        katuosoite = request.form["katuosoite"].strip()
        postinumero = request.form["postinumero"].strip()
        postitoimipaikka = request.form["postitoimipaikka"].strip()
        salasana = request.form["salasana"].strip()

        virheet = validoi_asiakaslomake(request.form)
        if virheet:
            for virhe in virheet:
                flash(virhe, "error")
            return render_template("form.html", asiakas=request.form, action="Lisää asiakas")

        salasana_hash = ph.hash(salasana)

        cur = mysql.connection.cursor()
        cur.execute("""
            INSERT INTO ASIAKAS
            (etunimi, sukunimi, sahkoposti, puhelin, katuosoite, postinumero, postitoimipaikka, salasana)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (etunimi, sukunimi, encrypt_value(sahkoposti), encrypt_value(puhelin), encrypt_value(katuosoite), 
              encrypt_value(postinumero), encrypt_value(postitoimipaikka), salasana_hash))
        mysql.connection.commit()
        cur.close()
        flash("Asiakas lisätty onnistuneesti!", "success")
        return redirect(url_for("index"))

    return render_template("form.html", action="Lisää asiakas")


@app.route("/muokkaa/<int:id>", methods=["GET", "POST"])
def muokkaa_asiakasta(id):
    cur = mysql.connection.cursor()
    if request.method == "POST":
        etunimi = request.form["etunimi"].strip()
        sukunimi = request.form["sukunimi"].strip()
        sahkoposti = request.form["sahkoposti"].strip()
        puhelin = request.form["puhelin"].strip()
        katuosoite = request.form["katuosoite"].strip()
        postinumero = request.form["postinumero"].strip()
        postitoimipaikka = request.form["postitoimipaikka"].strip()

        virheet = validoi_asiakaslomake(request.form)
        if virheet:
            for virhe in virheet:
                flash(virhe, "error")
            return render_template("form.html", asiakas=request.form, action="Päivitä asiakas")

        cur.execute("""
            UPDATE ASIAKAS
            SET etunimi=%s,
                sukunimi=%s,
                sahkoposti=%s,
                puhelin=%s,
                katuosoite=%s,
                postinumero=%s,
                postitoimipaikka=%s
            WHERE id=%s
            """, (etunimi, sukunimi, encrypt_value(sahkoposti), encrypt_value(puhelin), encrypt_value(katuosoite), 
              encrypt_value(postinumero), encrypt_value(postitoimipaikka), id))
        mysql.connection.commit()
        cur.close()
        flash("Asiakas päivitetty onnistuneesti!", "success")
        return redirect(url_for("index"))

    cur.execute("SELECT * FROM ASIAKAS WHERE id=%s", (id,))
    asiakas = cur.fetchone()
    cur.close()

    if not asiakas:
        flash("Asiakasta ei löytynyt.", "error")
        return redirect(url_for("index"))

    asiakas["sahkoposti"] = decrypt_value(asiakas["sahkoposti"]) if asiakas["sahkoposti"] else ""
    asiakas["puhelin"] = decrypt_value(asiakas["puhelin"]) if asiakas["puhelin"] else ""
    asiakas["katuosoite"] = decrypt_value(asiakas["katuosoite"]) if asiakas["katuosoite"] else ""
    asiakas["postinumero"] = decrypt_value(asiakas["postinumero"]) if asiakas["postinumero"] else ""
    asiakas["postitoimipaikka"] = decrypt_value(asiakas["postitoimipaikka"]) if asiakas["postitoimipaikka"] else ""

    return render_template("form.html", asiakas=asiakas, action="Päivitä asiakas")


@app.route("/poista/<int:id>", methods=["GET", "POST"])
def poista_asiakas(id):
    cur = mysql.connection.cursor()

    if request.method == "POST":
        cur.execute("DELETE FROM ASIAKAS WHERE id=%s", (id,))
        mysql.connection.commit()
        cur.close()
        flash("Asiakas poistettu onnistuneesti!", "success")
        return redirect(url_for("index"))

    cur.execute("SELECT * FROM ASIAKAS WHERE id=%s", (id,))
    asiakas = cur.fetchone()
    cur.close()

    if not asiakas:
        flash("Asiakasta ei löytynyt.", "error")
        return redirect(url_for("index"))

    return render_template("confirm_delete.html", asiakas=asiakas)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True, ssl_context="adhoc")