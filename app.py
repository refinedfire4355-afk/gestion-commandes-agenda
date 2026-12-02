import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import date, datetime
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

DOSSIER = Path(__file__).resolve().parent
FICHIER_CONFIG = DOSSIER / "config.json"
FICHIER_BASE = DOSSIER / "commandes.db"
UNITES = ["Unité(s)", "kg"]
MAX_LIGNES = 30
PRODUITS_PAR_DEFAUT = [
    "Rien",
]

config = {"produits": PRODUITS_PAR_DEFAUT}
if FICHIER_CONFIG.exists():
    config.update(json.loads(FICHIER_CONFIG.read_text(encoding="utf-8")))


# ---------- Base de données ----------
@contextmanager
def base():
    con = sqlite3.connect(FICHIER_BASE)
    con.row_factory = sqlite3.Row
    try:
        with con:
            con.executescript("""
                CREATE TABLE IF NOT EXISTS utilisateurs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    identifiant TEXT UNIQUE NOT NULL,
                    hash TEXT NOT NULL,
                    admin INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS commandes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nom TEXT NOT NULL,
                    date TEXT NOT NULL,
                    produits TEXT NOT NULL,
                    options TEXT NOT NULL,
                    validee_par TEXT,
                    validee_le TEXT);
                CREATE TABLE IF NOT EXISTS taches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    titre TEXT NOT NULL,
                    date TEXT NOT NULL,
                    faite INTEGER NOT NULL DEFAULT 0,
                    creee_par TEXT NOT NULL);
            """)
            yield con
    finally:
        con.close()


def nombre_utilisateurs():
    with base() as con:
        return con.execute("SELECT COUNT(*) FROM utilisateurs").fetchone()[0]


def utilisateur():
    if "user" not in g:
        g.user = None
        if session.get("uid"):
            with base() as con:
                g.user = con.execute("SELECT * FROM utilisateurs WHERE id=?", (session["uid"],)).fetchone()
    return g.user


def creer_compte(identifiant, mot_de_passe, admin=False):
    """Renvoie un message d'erreur, ou None si le compte est créé."""
    identifiant = identifiant.strip()
    if not 3 <= len(identifiant) <= 30:
        return "L'identifiant doit faire entre 3 et 30 caractères."
    if len(mot_de_passe) < 8:
        return "Le mot de passe doit faire au moins 8 caractères."
    try:
        with base() as con:
            con.execute("INSERT INTO utilisateurs (identifiant, hash, admin) VALUES (?, ?, ?)",
                        (identifiant, generate_password_hash(mot_de_passe), int(admin)))
    except sqlite3.IntegrityError:
        return "Cet identifiant existe déjà."
    return None


def connecte(f):
    @wraps(f)
    def interne(*args, **kwargs):
        if nombre_utilisateurs() == 0:
            return redirect(url_for("installation"))
        if not utilisateur():
            flash("Connectez-vous pour accéder à cette page.", "erreur")
            return redirect(url_for("connexion", suite=request.path))
        return f(*args, **kwargs)
    return interne


def admin_requis(f):
    @wraps(f)
    @connecte
    def interne(*args, **kwargs):
        if not utilisateur()["admin"]:
            abort(403)
        return f(*args, **kwargs)
    return interne


# ---------- Application ----------
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=100_000)


@app.before_request
def protection_csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400, "Formulaire expiré, rechargez la page.")


@app.context_processor
def injecter():
    return {"user": utilisateur(), "config": config}


def construire_commande(form):
    """Valide le formulaire et renvoie les données de la commande (ou lève ValueError)."""
    nom = form.get("nom", "").strip()
    if not nom:
        raise ValueError("Veuillez indiquer le nom ou la société.")
    try:
        jour = date.fromisoformat(form.get("date", ""))
    except ValueError:
        raise ValueError("Veuillez indiquer une date valide.")
    lignes = list(zip(form.getlist("produit"), form.getlist("quantite"), form.getlist("unite")))
    if len(lignes) > MAX_LIGNES:
        raise ValueError(f"Maximum {MAX_LIGNES} lignes de produits.")

    produits = []
    for i, (produit, quantite, unite) in enumerate(lignes, start=1):
        if produit == "Rien":
            continue
        try:
            q = float(quantite.replace(",", "."))
        except ValueError:
            raise ValueError(f"Quantité invalide pour le produit {i}.")
        if produit not in config["produits"] or unite not in UNITES or not 0 < q <= 1000:
            raise ValueError(f"Produit {i} invalide.")
        produits.append({"produit": produit, "quantite": f"{q:g}", "unite": unite})
    if not produits:
        raise ValueError("Veuillez sélectionner au moins un produit.")
    return (nom[:200], jour.isoformat(), json.dumps(produits, ensure_ascii=False),
            form.get("options", "").strip()[:1000])


def page_formulaire(form=None):
    if form:
        lignes = list(zip(form.getlist("produit"), form.getlist("quantite"), form.getlist("unite")))
    else:
        lignes = [("Rien", "1", UNITES[0])] * 3
    return render_template("index.html", unites=UNITES, lignes=lignes, form=form or {},
                           aujourdhui=date.today().isoformat(), max_lignes=MAX_LIGNES)


@app.route("/", methods=["GET", "POST"])
@connecte
def index():
    if request.method == "POST":
        try:
            commande = construire_commande(request.form)
        except ValueError as e:
            flash(str(e), "erreur")
            return page_formulaire(request.form)
        with base() as con:
            con.execute("INSERT INTO commandes (nom, date, produits, options) VALUES (?, ?, ?, ?)", commande)
        flash("Merci ! Votre commande a bien été enregistrée.", "succes")
        return redirect(url_for("index"))
    return page_formulaire()


@app.route("/installation", methods=["GET", "POST"])
def installation():
    if nombre_utilisateurs() > 0:
        return redirect(url_for("connexion"))
    if request.method == "POST":
        erreur = creer_compte(request.form.get("identifiant", ""), request.form.get("mot_de_passe", ""), admin=True)
        if erreur:
            flash(erreur, "erreur")
        else:
            flash("Compte administrateur créé. Connectez-vous.", "succes")
            return redirect(url_for("connexion"))
    return render_template("auth.html", titre="Premier démarrage",
                           sous_titre="Créez le compte administrateur du site.",
                           bouton="Créer le compte", action=url_for("installation"), nouveau=True)


@app.route("/connexion", methods=["GET", "POST"])
def connexion():
    if nombre_utilisateurs() == 0:
        return redirect(url_for("installation"))
    if request.method == "POST":
        with base() as con:
            u = con.execute("SELECT * FROM utilisateurs WHERE identifiant=?",
                            (request.form.get("identifiant", "").strip(),)).fetchone()
        if u and check_password_hash(u["hash"], request.form.get("mot_de_passe", "")):
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(16)
            suite = request.args.get("suite", "")
            if suite.startswith("/") and not suite.startswith("//"):
                return redirect(suite)
            return redirect(url_for("commandes"))
        flash("Identifiant ou mot de passe incorrect.", "erreur")
    return render_template("auth.html", titre="Connexion", sous_titre="Accédez aux commandes.",
                           bouton="Se connecter", action=url_for("connexion", suite=request.args.get("suite", "")),
                           nouveau=False)


@app.route("/deconnexion")
def deconnexion():
    session.pop("uid", None)
    flash("Vous êtes déconnecté.", "succes")
    return redirect(url_for("index"))


@app.route("/commandes")
@connecte
def commandes():
    validees = request.args.get("vue") == "validees"
    requete = ("SELECT * FROM commandes WHERE validee_le IS NOT NULL ORDER BY id DESC" if validees
               else "SELECT * FROM commandes WHERE validee_le IS NULL ORDER BY date, id")
    with base() as con:
        nb_attente = con.execute("SELECT COUNT(*) FROM commandes WHERE validee_le IS NULL").fetchone()[0]
        nb_validees = con.execute("SELECT COUNT(*) FROM commandes WHERE validee_le IS NOT NULL").fetchone()[0]
        liste = [dict(r, produits=json.loads(r["produits"]),
                      date=date.fromisoformat(r["date"]).strftime("%d/%m/%Y"))
                 for r in con.execute(requete)]
    return render_template("commandes.html", liste=liste, validees=validees,
                           nb_attente=nb_attente, nb_validees=nb_validees)


@app.post("/commandes/<int:numero>/valider")
@connecte
def valider(numero):
    with base() as con:
        con.execute("UPDATE commandes SET validee_par=?, validee_le=? WHERE id=? AND validee_le IS NULL",
                    (utilisateur()["identifiant"], datetime.now().strftime("%d/%m/%Y %H:%M"), numero))
    flash("Commande validée.", "succes")
    return redirect(url_for("commandes"))


@app.post("/commandes/<int:numero>/supprimer")
@connecte
def supprimer(numero):
    with base() as con:
        con.execute("DELETE FROM commandes WHERE id=?", (numero,))
    flash("Commande supprimée.", "succes")
    if request.form.get("vue") == "validees":
        return redirect(url_for("commandes", vue="validees"))
    return redirect(url_for("commandes"))


@app.route("/agenda")
@connecte
def agenda():
    with base() as con:
        cmds = con.execute("SELECT * FROM commandes ORDER BY date").fetchall()
        tches = con.execute("SELECT * FROM taches ORDER BY date").fetchall()
    jours = {}
    for c in cmds:
        jours.setdefault(c["date"], {"commandes": [], "taches": []})["commandes"].append(dict(c, produits=json.loads(c["produits"])))
    for t in tches:
        jours.setdefault(t["date"], {"commandes": [], "taches": []})["taches"].append(dict(t))
    jours_fr = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
    agenda_jours = [
        {"date": d, "date_affichee": f"{jours_fr[date.fromisoformat(d).weekday()]} {date.fromisoformat(d).strftime('%d/%m/%Y')}", **contenu}
        for d, contenu in sorted(jours.items())
    ]
    return render_template("agenda.html", agenda_jours=agenda_jours, aujourdhui=date.today().isoformat())


@app.post("/agenda/taches")
@connecte
def ajouter_tache():
    titre = request.form.get("titre", "").strip()[:200]
    try:
        jour = date.fromisoformat(request.form.get("date", ""))
    except ValueError:
        flash("Date de tâche invalide.", "erreur")
        return redirect(url_for("agenda"))
    if not titre:
        flash("Veuillez indiquer un intitulé de tâche.", "erreur")
        return redirect(url_for("agenda"))
    with base() as con:
        con.execute("INSERT INTO taches (titre, date, creee_par) VALUES (?, ?, ?)",
                    (titre, jour.isoformat(), utilisateur()["identifiant"]))
    flash("Tâche ajoutée.", "succes")
    return redirect(url_for("agenda"))


@app.post("/agenda/taches/<int:numero>/basculer")
@connecte
def basculer_tache(numero):
    with base() as con:
        con.execute("UPDATE taches SET faite = 1 - faite WHERE id=?", (numero,))
    return redirect(url_for("agenda"))


@app.post("/agenda/taches/<int:numero>/supprimer")
@connecte
def supprimer_tache(numero):
    with base() as con:
        con.execute("DELETE FROM taches WHERE id=?", (numero,))
    flash("Tâche supprimée.", "succes")
    return redirect(url_for("agenda"))


@app.route("/reglages", methods=["GET", "POST"])
@admin_requis
def reglages():
    if request.method == "POST":
        produits = [p.strip()[:100] for p in request.form.get("produits", "").splitlines() if p.strip()]
        config["produits"] = ["Rien"] + [p for p in dict.fromkeys(produits) if p != "Rien"]
        FICHIER_CONFIG.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        flash("Produits enregistrés.", "succes")
        return redirect(url_for("reglages"))
    return render_template("reglages.html")


@app.route("/comptes", methods=["GET", "POST"])
@admin_requis
def comptes():
    if request.method == "POST":
        erreur = creer_compte(request.form.get("identifiant", ""), request.form.get("mot_de_passe", ""),
                              admin="admin" in request.form)
        flash(erreur or "Compte créé.", "erreur" if erreur else "succes")
        return redirect(url_for("comptes"))
    with base() as con:
        liste = con.execute("SELECT id, identifiant, admin FROM utilisateurs ORDER BY identifiant").fetchall()
    return render_template("comptes.html", liste=liste)


@app.post("/comptes/<int:numero>/supprimer")
@admin_requis
def supprimer_compte(numero):
    if numero == utilisateur()["id"]:
        flash("Vous ne pouvez pas supprimer votre propre compte.", "erreur")
    else:
        with base() as con:
            con.execute("DELETE FROM utilisateurs WHERE id=?", (numero,))
        flash("Compte supprimé.", "succes")
    return redirect(url_for("comptes"))


if __name__ == "__main__":
    # Pas de mode debug : il ouvrirait deux fois l'application
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "5000")))
