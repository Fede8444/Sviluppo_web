from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash, Response
from functools import wraps
from contextlib import contextmanager
import secrets
import hashlib

import email_config
import mysql.connector
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta
from decimal import Decimal

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

token_validi = set()

CATEGORIE = [
    ("smartphone", "Smartphone"),
    ("memoria", "Memoria"),
    ("cuffie", "Cuffie"),
    ("schede-video", "Schede video"),
    ("accessori", "Accessori"),
    ("periferiche", "Periferiche"),
    ("processori", "Processori"),
    ("monitor", "Monitor")
]
CATEGORIE_NOMI = dict(CATEGORIE)

STATI_VERIFICA = ("email_da_verificare", "login_da_verificare", "password_da_reimpostare")

ERRORE_PASSWORD = (
    "La password deve contenere almeno 8 caratteri, "
    "una lettera maiuscola, una minuscola, un numero "
    "e un carattere speciale."
)


# ---------------------------------------------------------------- DATABASE

def connetti_db():
    return mysql.connector.connect(
        host="localhost", user="root", password="", database="fvecchia"
    )


@contextmanager
def db():
    """Apre la connessione, fa rollback se c'è un errore e chiude sempre."""
    conn = connetti_db()
    cursor = conn.cursor()
    try:
        yield conn, cursor
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


def query(sql, params=(), uno=False):
    with db() as (conn, cursor):
        cursor.execute(sql, params)
        return cursor.fetchone() if uno else cursor.fetchall()


def esegui(sql, params=()):
    with db() as (conn, cursor):
        cursor.execute(sql, params)
        conn.commit()
        return cursor.rowcount


# ---------------------------------------------------------------- UTILITÀ

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def genera_codice():
    return str(secrets.randbelow(900000) + 100000)


def scadenza_codice():
    return datetime.now() + timedelta(minutes=10)


def valida_password(p):
    return (
        len(p) >= 8
        and any(c.isupper() for c in p)
        and any(c.islower() for c in p)
        and any(c.isdigit() for c in p)
        and any(not c.isalnum() for c in p)
    )


def invia_email(destinatario, oggetto, messaggio):
    email = EmailMessage()
    email["Subject"] = oggetto
    email["From"] = email_config.email
    email["To"] = destinatario
    email.set_content(messaggio)

    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(email_config.email, email_config.password_email.replace(" ", ""))
        server.send_message(email)


def invia_codice(destinatario, oggetto, intro, codice):
    invia_email(
        destinatario, oggetto,
        intro + codice + "\n\nIl codice scade dopo 10 minuti."
    )


def pulisci_sessione(*chiavi):
    for chiave in chiavi:
        session.pop(chiave, None)


def invalida_token():
    token = session.pop("token", None)
    if token:
        token_validi.discard(token)


def in_verifica():
    return any(session.get(k) for k in STATI_VERIFICA)


def leggi_prezzo(valore):
    valore = valore.strip().replace(",", ".")
    try:
        numero = float(valore)
    except ValueError:
        return None
    return numero if 0 <= numero < 10**9 else None


# ---------------------------------------------------------------- ACCESSO

def login_required(f):
    @wraps(f)
    def decoratore(*args, **kwargs):
        if session.get("token") not in token_validi:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decoratore


def admin_required(f):
    @wraps(f)
    @login_required
    def decoratore(*args, **kwargs):
        risultato = query(
            "SELECT ruolo FROM persone WHERE id_persona = %s",
            (session["id_persona"],), uno=True
        )
        if risultato is None or risultato[0] != "gestore":
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decoratore


@app.context_processor
def dati_globali():
    num_carrello = 0
    id_persona = session.get("id_persona")

    if id_persona and session.get("token") in token_validi:
        num_carrello = int(query(
            "SELECT COALESCE(SUM(quantita), 0) FROM carrello WHERE id_persona = %s",
            (id_persona,), uno=True
        )[0])

    return {
        "categorie": CATEGORIE,
        "categorie_nomi": CATEGORIE_NOMI,
        "num_carrello": num_carrello
    }


@app.before_request
def controllo_accesso():
    endpoint = request.endpoint

    if endpoint in ["login", "registrati", "password_dimenticata", "static"]:
        return

    if endpoint in ("verifica", "rinvia_codice"):
        return None if in_verifica() else redirect(url_for("login"))

    if endpoint == "reimposta_password":
        if session.get("id_persona_reimposta"):
            return
        return redirect(url_for("password_dimenticata"))

    if session.get("token") not in token_validi:
        return redirect(url_for("login"))


# ---------------------------------------------------------------- REGISTRAZIONE / LOGIN

@app.route("/registrati", methods=["GET", "POST"])
def registrati():
    errore = None

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password_inserita = request.form.get("password", "")

        if not username or not password_inserita:
            errore = "Compila tutti i campi!"

        elif not valida_password(password_inserita):
            errore = ERRORE_PASSWORD

        else:
            codice = genera_codice()

            with db() as (conn, cursor):
                cursor.execute(
                    "SELECT id_persona, verificato FROM persone WHERE username = %s",
                    (username,)
                )
                persona = cursor.fetchone()

                if persona is not None and persona[1] == 1:
                    errore = "Questa email è già registrata!"

                else:
                    if persona is None:
                        cursor.execute("""
                            INSERT INTO persone
                            (username, pass, verificato, codice_verifica, scadenza_codice)
                            VALUES (%s, %s, 0, %s, %s)
                        """, (username, hash_password(password_inserita), codice, scadenza_codice()))
                    else:
                        cursor.execute("""
                            UPDATE persone
                            SET pass = %s, codice_verifica = %s, scadenza_codice = %s
                            WHERE username = %s
                        """, (hash_password(password_inserita), codice, scadenza_codice(), username))

                    conn.commit()

                    invalida_token()
                    pulisci_sessione(
                        "id_persona", "ruolo", "login_da_verificare",
                        "password_da_reimpostare", "id_persona_reimposta"
                    )
                    session["email_da_verificare"] = username

            if errore is None:
                try:
                    invia_codice(username, "Conferma il tuo account",
                                 "Il tuo codice di verifica è: ", codice)
                    return redirect(url_for("verifica"))

                except Exception as e:
                    print("Errore invio email:", e)
                    session.pop("email_da_verificare", None)
                    return render_template(
                        "registrati.html",
                        errore="Non è stato possibile inviare l'email."
                    )

    return render_template("registrati.html", errore=errore)


@app.route("/verifica", methods=["GET", "POST"])
def verifica():
    errore = None

    email = session.get("email_da_verificare")
    id_persona_login = session.get("login_da_verificare")
    id_persona_reset = session.get("password_da_reimpostare")

    if not in_verifica():
        return redirect(url_for("login"))

    if request.method == "POST":
        codice_inserito = request.form.get("codice", "").strip()

        with db() as (conn, cursor):
            if email:
                cursor.execute("""
                    SELECT id_persona, codice_verifica, scadenza_codice, ruolo
                    FROM persone WHERE username = %s AND verificato = 0
                """, (email,))
            else:
                cursor.execute("""
                    SELECT id_persona, codice_verifica, scadenza_codice, ruolo
                    FROM persone WHERE id_persona = %s AND verificato = 1
                """, (id_persona_login or id_persona_reset,))

            risultato = cursor.fetchone()

            if risultato is None or risultato[1] is None:
                errore = "Codice non disponibile."

            elif risultato[1] != codice_inserito:
                errore = "Codice non corretto!"

            elif risultato[2] is None or datetime.now() > risultato[2]:
                errore = "Il codice è scaduto."

            else:
                cursor.execute(
                    "UPDATE persone SET " + ("verificato = 1, " if email else "") +
                    "codice_verifica = NULL, scadenza_codice = NULL WHERE id_persona = %s",
                    (risultato[0],)
                )
                conn.commit()
                id_persona, ruolo = risultato[0], risultato[3]

        if errore is None:

            if id_persona_reset:
                session.pop("password_da_reimpostare", None)
                session["id_persona_reimposta"] = id_persona_reset
                return redirect(url_for("reimposta_password"))

            pulisci_sessione("email_da_verificare", "login_da_verificare")

            token = secrets.token_urlsafe(32)
            token_validi.add(token)

            session["token"] = token
            session["id_persona"] = id_persona
            session["ruolo"] = ruolo

            flash(
                "Registrazione completata! Benvenuto su ElectroShop."
                if email else "Accesso effettuato correttamente!"
            )

            return redirect(url_for("admin" if ruolo == "gestore" else "dashboard"))

    return render_template("verifica.html", errore=errore)


@app.route("/password-dimenticata", methods=["GET", "POST"])
def password_dimenticata():
    errore = None

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()

        if not username:
            errore = "Inserisci la tua email."

        else:
            persona = query(
                "SELECT id_persona FROM persone WHERE username = %s AND verificato = 1",
                (username,), uno=True
            )

            if persona is None:
                errore = "Non esiste un account verificato con questa email."

            else:
                codice = genera_codice()
                esegui("""
                    UPDATE persone SET codice_verifica = %s, scadenza_codice = %s
                    WHERE id_persona = %s
                """, (codice, scadenza_codice(), persona[0]))

                pulisci_sessione(
                    "email_da_verificare", "login_da_verificare", "id_persona_reimposta"
                )
                session["password_da_reimpostare"] = persona[0]

                try:
                    invia_codice(
                        username, "Reimpostazione password ElectroShop",
                        "Il tuo codice per reimpostare la password è: ", codice
                    )
                    return redirect(url_for("verifica"))

                except Exception as e:
                    print("Errore invio email:", e)
                    session.pop("password_da_reimpostare", None)
                    errore = "Non è stato possibile inviare l'email. Riprova."

    return render_template("password_dimenticata.html", errore=errore)


@app.route("/reimposta-password", methods=["GET", "POST"])
def reimposta_password():
    errore = None
    id_persona = session.get("id_persona_reimposta")

    if not id_persona:
        return redirect(url_for("password_dimenticata"))

    if request.method == "POST":
        nuova_password = request.form.get("password", "")

        if not valida_password(nuova_password):
            errore = ERRORE_PASSWORD

        elif nuova_password != request.form.get("conferma_password", ""):
            errore = "Le password non coincidono."

        else:
            esegui(
                "UPDATE persone SET pass = %s WHERE id_persona = %s AND verificato = 1",
                (hash_password(nuova_password), id_persona)
            )
            session.pop("id_persona_reimposta", None)
            flash("Password modificata correttamente. Ora puoi accedere.")
            return redirect(url_for("login"))

    return render_template("reimposta_password.html", errore=errore)


@app.route("/rinvia-codice", methods=["POST"])
def rinvia_codice():
    email = session.get("email_da_verificare")
    id_persona = session.get("login_da_verificare") or session.get("password_da_reimpostare")

    if not in_verifica():
        return redirect(url_for("login"))

    codice = genera_codice()
    destinatario = None
    aggiornato = 0

    with db() as (conn, cursor):
        if email:
            # Registrazione: account non ancora verificato
            destinatario = email
            cursor.execute("""
                UPDATE persone SET codice_verifica = %s, scadenza_codice = %s
                WHERE username = %s AND verificato = 0
            """, (codice, scadenza_codice(), email))
            aggiornato = cursor.rowcount

        else:
            # Login o reset password: account già verificato
            cursor.execute(
                "SELECT username FROM persone WHERE id_persona = %s AND verificato = 1",
                (id_persona,)
            )
            persona = cursor.fetchone()

            if persona is not None:
                destinatario = persona[0]
                cursor.execute("""
                    UPDATE persone SET codice_verifica = %s, scadenza_codice = %s
                    WHERE id_persona = %s
                """, (codice, scadenza_codice(), id_persona))
                aggiornato = cursor.rowcount

        conn.commit()

    if aggiornato == 0 or destinatario is None:
        return render_template("verifica.html", errore="Non è possibile inviare un nuovo codice.")

    try:
        invia_codice(destinatario, "Nuovo codice di verifica", "Il tuo nuovo codice è: ", codice)
        flash("Nuovo codice inviato!")
        return redirect(url_for("verifica"))

    except Exception as e:
        print("Errore invio email:", e)
        return render_template("verifica.html", errore="Errore durante l'invio. Riprova.")


@app.route("/login", methods=["GET", "POST"])
def login():
    errore = None

    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password_inserita = request.form.get("password", "")

        persona = query(
            "SELECT id_persona, pass, verificato FROM persone WHERE username = %s",
            (username,), uno=True
        )

        if persona is None:
            errore = "Email non registrata!"

        elif persona[1] != hash_password(password_inserita):
            errore = "Password non corretta!"

        elif persona[2] == 0:
            errore = "Devi prima verificare la tua email!"

        else:
            codice = genera_codice()
            esegui("""
                UPDATE persone SET codice_verifica = %s, scadenza_codice = %s
                WHERE id_persona = %s
            """, (codice, scadenza_codice(), persona[0]))

            invalida_token()
            pulisci_sessione(
                "id_persona", "ruolo", "email_da_verificare", "login_da_verificare"
            )
            session["login_da_verificare"] = persona[0]

            try:
                invia_codice(username, "Codice di sicurezza per il login",
                             "Il tuo codice di sicurezza è: ", codice)
                return redirect(url_for("verifica"))

            except Exception as e:
                print("Errore invio email:", e)
                session.pop("login_da_verificare", None)
                errore = "Non è stato possibile inviare il codice."

    return render_template("login.html", errore=errore)


@app.route("/logout")
@login_required
def logout():
    invalida_token()
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- NEGOZIO

@app.route("/")
def home():
    return redirect(url_for("dashboard", **request.args))


@app.route("/dashboard")
@login_required
def dashboard():
    ricerca = request.args.get("q", "").strip()
    solo_disponibili = request.args.get("disponibili") == "1"
    ordine = request.args.get("ordine", "recenti")
    categoria = request.args.get("categoria", "")

    if categoria not in CATEGORIE_NOMI:
        categoria = ""

    prezzo_min_txt = request.args.get("prezzo_min", "").strip()
    prezzo_max_txt = request.args.get("prezzo_max", "").strip()
    prezzo_min = leggi_prezzo(prezzo_min_txt)
    prezzo_max = leggi_prezzo(prezzo_max_txt)

    if prezzo_min is None:
        prezzo_min_txt = ""

    if prezzo_max is None:
        prezzo_max_txt = ""

    if prezzo_min is not None and prezzo_max is not None and prezzo_min > prezzo_max:
        prezzo_min, prezzo_max = prezzo_max, prezzo_min
        prezzo_min_txt, prezzo_max_txt = prezzo_max_txt, prezzo_min_txt

    ordinamenti = {
        "recenti": "id_prodotto DESC",
        "prezzo_asc": "prezzo ASC, id_prodotto DESC",
        "prezzo_desc": "prezzo DESC, id_prodotto DESC",
        "nome": "nome ASC, id_prodotto DESC"
    }

    if ordine not in ordinamenti:
        ordine = "recenti"

    condizioni, parametri = [], []

    if ricerca:
        condizioni.append("(nome LIKE %s OR descrizione LIKE %s)")
        parametri += ["%" + ricerca + "%"] * 2

    if prezzo_min is not None:
        condizioni.append("prezzo >= %s")
        parametri.append(prezzo_min)

    if prezzo_max is not None:
        condizioni.append("prezzo <= %s")
        parametri.append(prezzo_max)

    if solo_disponibili:
        condizioni.append("quantita > 0")

    if categoria:
        condizioni.append("categoria = %s")
        parametri.append(categoria)

    sql = "SELECT id_prodotto, nome, descrizione, prezzo, quantita FROM prodotti"

    if condizioni:
        sql += " WHERE " + " AND ".join(condizioni)

    sql += " ORDER BY " + ordinamenti[ordine]

    with db() as (conn, cursor):
        cursor.execute(sql, tuple(parametri))
        prodotti = cursor.fetchall()

        # ID dei prodotti salvati nei preferiti
        cursor.execute(
            "SELECT id_prodotto FROM preferiti WHERE id_persona = %s",
            (session["id_persona"],)
        )
        preferiti_ids = {riga[0] for riga in cursor.fetchall()}

    filtri = {
        "q": ricerca,
        "prezzo_min": prezzo_min_txt,
        "prezzo_max": prezzo_max_txt,
        "disponibili": solo_disponibili,
        "ordine": ordine,
        "categoria": categoria
    }

    filtri_attivi = (
        prezzo_min is not None
        or prezzo_max is not None
        or solo_disponibili
        or ordine != "recenti"
    )

    return render_template(
        "negozio.html",
        prodotti=prodotti,
        filtri=filtri,
        filtri_attivi=filtri_attivi,
        preferiti_ids=preferiti_ids
    )


@app.route("/prodotto/<int:id_prodotto>")
@login_required
def dettaglio_prodotto(id_prodotto):

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id_prodotto, nome, descrizione, prezzo, quantita
            FROM prodotti WHERE id_prodotto = %s
        """, (id_prodotto,))
        prodotto = cursor.fetchone()

        if prodotto is None:
            return "Prodotto non trovato", 404

        cursor.execute(
            "SELECT AVG(voto), COUNT(*) FROM recensioni WHERE id_prodotto = %s",
            (id_prodotto,)
        )
        riepilogo = cursor.fetchone()

        cursor.execute("""
            SELECT r.voto, r.commento, r.data_recensione, p.username
            FROM recensioni r
            JOIN persone p ON r.id_persona = p.id_persona
            WHERE r.id_prodotto = %s
            ORDER BY r.data_recensione DESC
        """, (id_prodotto,))
        recensioni = cursor.fetchall()

        cursor.execute("""
            SELECT id_recensione FROM recensioni
            WHERE id_prodotto = %s AND id_persona = %s
        """, (id_prodotto, session["id_persona"]))
        recensione_utente = cursor.fetchone()

    return render_template(
        "prodotto.html",
        prodotto=prodotto,
        media_voti=float(riepilogo[0]) if riepilogo[0] is not None else 0,
        numero_recensioni=riepilogo[1],
        recensioni=recensioni,
        recensione_utente=recensione_utente
    )


@app.route("/prodotto/<int:id_prodotto>/recensione", methods=["POST"])
@login_required
def aggiungi_recensione(id_prodotto):
    pagina = redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))
    commento = request.form.get("commento", "").strip()

    try:
        voto = int(request.form.get("voto", ""))

        if not 1 <= voto <= 5:
            raise ValueError

    except ValueError:
        flash("Seleziona un voto valido da 1 a 5.")
        return pagina

    if not commento:
        flash("Inserisci un commento prima di pubblicare la recensione.")
        return pagina

    with db() as (conn, cursor):
        cursor.execute(
            "SELECT id_prodotto FROM prodotti WHERE id_prodotto = %s", (id_prodotto,)
        )

        if cursor.fetchone() is None:
            return "Prodotto non trovato", 404

        cursor.execute("""
            SELECT id_recensione FROM recensioni
            WHERE id_prodotto = %s AND id_persona = %s
        """, (id_prodotto, session["id_persona"]))

        if cursor.fetchone() is not None:
            flash("Hai già pubblicato una recensione per questo prodotto.")

        else:
            cursor.execute("""
                INSERT INTO recensioni (id_prodotto, id_persona, voto, commento)
                VALUES (%s, %s, %s, %s)
            """, (id_prodotto, session["id_persona"], voto, commento))
            conn.commit()
            flash("La tua recensione è stata pubblicata correttamente!")

    return pagina


@app.route("/immagine/<int:id_prodotto>")
@login_required
def immagine_prodotto(id_prodotto):
    risultato = query(
        "SELECT immagine, tipo_immagine FROM prodotti WHERE id_prodotto = %s",
        (id_prodotto,), uno=True
    )

    if risultato is None or risultato[0] is None:
        return "", 404

    return Response(risultato[0], mimetype=risultato[1] or "application/octet-stream")


# ---------------------------------------------------------------- PREFERITI

@app.route("/preferiti")
@login_required
def preferiti():
    prodotti = query("""
        SELECT p.id_prodotto, p.nome, p.descrizione, p.prezzo, p.quantita
        FROM preferiti f
        JOIN prodotti p ON f.id_prodotto = p.id_prodotto
        WHERE f.id_persona = %s
        ORDER BY f.id_preferito DESC
    """, (session["id_persona"],))

    return render_template("preferiti.html", prodotti=prodotti)


@app.route("/preferiti/toggle/<int:id_prodotto>", methods=["POST"])
@login_required
def toggle_preferito(id_prodotto):
    id_persona = session["id_persona"]

    with db() as (conn, cursor):
        cursor.execute(
            "SELECT id_preferito FROM preferiti WHERE id_persona = %s AND id_prodotto = %s",
            (id_persona, id_prodotto)
        )

        if cursor.fetchone():
            cursor.execute(
                "DELETE FROM preferiti WHERE id_persona = %s AND id_prodotto = %s",
                (id_persona, id_prodotto)
            )
            flash("Prodotto rimosso dai preferiti.")

        else:
            cursor.execute(
                "SELECT id_prodotto FROM prodotti WHERE id_prodotto = %s", (id_prodotto,)
            )

            if cursor.fetchone() is None:
                return "Prodotto non trovato", 404

            cursor.execute(
                "INSERT INTO preferiti (id_persona, id_prodotto) VALUES (%s, %s)",
                (id_persona, id_prodotto)
            )
            flash("Prodotto aggiunto ai preferiti!")

        conn.commit()

    # Accetta solo destinazioni interne al sito
    destinazione = request.form.get("next", "")

    if (
        not destinazione.startswith("/")
        or destinazione.startswith("//")
        or "\\" in destinazione
    ):
        destinazione = url_for("dashboard")

    return redirect(destinazione)


# ---------------------------------------------------------------- CARRELLO E ORDINI

def leggi_carrello(cursor, id_persona):
    cursor.execute("""
        SELECT c.id_prodotto, p.nome, p.prezzo, c.quantita, p.quantita
        FROM carrello c
        JOIN prodotti p ON c.id_prodotto = p.id_prodotto
        WHERE c.id_persona = %s
        ORDER BY c.id_carrello DESC
    """, (id_persona,))
    return cursor.fetchall()


def calcola_totale(articoli):
    return sum((Decimal(str(a[2])) * a[3] for a in articoli), Decimal("0"))


@app.route("/carrello")
@login_required
def carrello():
    with db() as (conn, cursor):
        articoli = leggi_carrello(cursor, session["id_persona"])

    return render_template("carrello.html", articoli=articoli, totale=calcola_totale(articoli))


@app.route("/carrello/aggiungi/<int:id_prodotto>", methods=["POST"])
@login_required
def aggiungi_al_carrello(id_prodotto):

    try:
        quantita = int(request.form.get("quantita", "1"))

        if quantita < 1:
            raise ValueError

    except ValueError:
        flash("Quantità non valida.")
        return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))

    azione = request.form.get("azione", "carrello")

    with db() as (conn, cursor):
        cursor.execute("SELECT quantita FROM prodotti WHERE id_prodotto = %s", (id_prodotto,))
        prodotto = cursor.fetchone()

        if prodotto is None:
            return "Prodotto non trovato", 404

        disponibile = prodotto[0]

        if disponibile < 1:
            flash("Prodotto esaurito.")
            return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))

        cursor.execute(
            "SELECT quantita FROM carrello WHERE id_persona = %s AND id_prodotto = %s",
            (session["id_persona"], id_prodotto)
        )
        presente = cursor.fetchone()

        nuova_quantita = (presente[0] if presente else 0) + quantita

        if nuova_quantita > disponibile:
            nuova_quantita = disponibile
            flash("Hai raggiunto la quantità massima disponibile.")

        if presente:
            cursor.execute("""
                UPDATE carrello SET quantita = %s
                WHERE id_persona = %s AND id_prodotto = %s
            """, (nuova_quantita, session["id_persona"], id_prodotto))
        else:
            cursor.execute("""
                INSERT INTO carrello (id_persona, id_prodotto, quantita)
                VALUES (%s, %s, %s)
            """, (session["id_persona"], id_prodotto, nuova_quantita))

        conn.commit()

    if azione == "acquista":
        return redirect(url_for("checkout"))

    flash("Prodotto aggiunto al carrello!")
    return redirect(url_for("carrello"))


@app.route("/carrello/aggiorna/<int:id_prodotto>", methods=["POST"])
@login_required
def aggiorna_carrello(id_prodotto):

    try:
        quantita = int(request.form.get("quantita", ""))

        if quantita < 1:
            raise ValueError

    except ValueError:
        flash("Quantità non valida.")
        return redirect(url_for("carrello"))

    with db() as (conn, cursor):
        cursor.execute("SELECT quantita FROM prodotti WHERE id_prodotto = %s", (id_prodotto,))
        prodotto = cursor.fetchone()

        if prodotto is None or prodotto[0] < 1:
            cursor.execute(
                "DELETE FROM carrello WHERE id_persona = %s AND id_prodotto = %s",
                (session["id_persona"], id_prodotto)
            )
            flash("Il prodotto non è più disponibile ed è stato rimosso.")

        else:
            if quantita > prodotto[0]:
                quantita = prodotto[0]
                flash("Quantità ridotta al massimo disponibile.")

            cursor.execute("""
                UPDATE carrello SET quantita = %s
                WHERE id_persona = %s AND id_prodotto = %s
            """, (quantita, session["id_persona"], id_prodotto))

        conn.commit()

    return redirect(url_for("carrello"))


@app.route("/carrello/rimuovi/<int:id_prodotto>", methods=["POST"])
@login_required
def rimuovi_dal_carrello(id_prodotto):
    esegui(
        "DELETE FROM carrello WHERE id_persona = %s AND id_prodotto = %s",
        (session["id_persona"], id_prodotto)
    )
    flash("Prodotto rimosso dal carrello.")
    return redirect(url_for("carrello"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    id_persona = session["id_persona"]
    errore = None
    dati = {}

    with db() as (conn, cursor):
        articoli = leggi_carrello(cursor, id_persona)

        if not articoli:
            flash("Il tuo carrello è vuoto.")
            return redirect(url_for("carrello"))

        for a in articoli:
            if a[3] > a[4]:
                flash("«" + a[1] + "» non è disponibile nella quantità richiesta. Modifica il carrello.")
                return redirect(url_for("carrello"))

        totale = calcola_totale(articoli)

        if request.method == "POST":
            dati = request.form

            nome, cognome, indirizzo, citta, cap, provincia, telefono = (
                dati.get(k, "").strip()
                for k in ("nome", "cognome", "indirizzo", "citta", "cap", "provincia", "telefono")
            )
            provincia = provincia.upper()
            cifre_telefono = sum(c.isdigit() for c in telefono)

            if not all([nome, cognome, indirizzo, citta, cap, provincia, telefono]):
                errore = "Compila tutti i campi obbligatori."

            elif not (cap.isdigit() and len(cap) == 5):
                errore = "Il CAP deve essere di 5 cifre."

            elif not (len(provincia) == 2 and provincia.isalpha()):
                errore = "Inserisci la sigla della provincia (2 lettere)."

            elif cifre_telefono < 6 or not all(c.isdigit() or c in "+ -" for c in telefono):
                errore = "Numero di telefono non valido."

            else:
                cursor.execute("""
                    INSERT INTO ordini
                    (id_persona, nome, cognome, indirizzo, citta,
                     cap, provincia, telefono, totale)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (id_persona, nome, cognome, indirizzo, citta,
                      cap, provincia, telefono, totale))

                id_ordine = cursor.lastrowid

                for a in articoli:

                    # Scala il magazzino solo se c'è ancora abbastanza quantità
                    cursor.execute("""
                        UPDATE prodotti SET quantita = quantita - %s
                        WHERE id_prodotto = %s AND quantita >= %s
                    """, (a[3], a[0], a[3]))

                    if cursor.rowcount == 0:
                        conn.rollback()
                        flash("«" + a[1] + "» non è più disponibile nella quantità richiesta.")
                        return redirect(url_for("carrello"))

                    cursor.execute("""
                        INSERT INTO righe_ordine
                        (id_ordine, id_prodotto, nome_prodotto, quantita, prezzo_unitario)
                        VALUES (%s, %s, %s, %s, %s)
                    """, (id_ordine, a[0], a[1], a[3], a[2]))

                cursor.execute("DELETE FROM carrello WHERE id_persona = %s", (id_persona,))
                conn.commit()

                return redirect(url_for("ordine_confermato", id_ordine=id_ordine))

    return render_template(
        "checkout.html", articoli=articoli, totale=totale, errore=errore, dati=dati
    )


@app.route("/ordine/<int:id_ordine>")
@login_required
def ordine_confermato(id_ordine):

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id_ordine, nome, cognome, indirizzo, citta,
                   cap, provincia, telefono, totale, data_ordine
            FROM ordini
            WHERE id_ordine = %s AND id_persona = %s
        """, (id_ordine, session["id_persona"]))
        ordine = cursor.fetchone()

        if ordine is None:
            return "Ordine non trovato", 404

        cursor.execute("""
            SELECT nome_prodotto, quantita, prezzo_unitario
            FROM righe_ordine WHERE id_ordine = %s
        """, (id_ordine,))
        righe = cursor.fetchall()

    return render_template("ordine_confermato.html", ordine=ordine, righe=righe)


@app.route("/ordini")
@login_required
def ordini():
    lista_ordini = query("""
        SELECT id_ordine, data_ordine, totale, stato
        FROM ordini
        WHERE id_persona = %s
        ORDER BY data_ordine DESC, id_ordine DESC
    """, (session["id_persona"],))

    return render_template("ordini.html", ordini=lista_ordini)


@app.route("/account")
@login_required
def account():
    persona = query(
        "SELECT username, ruolo FROM persone WHERE id_persona = %s",
        (session["id_persona"],), uno=True
    )

    if persona is None:
        session.clear()
        return redirect(url_for("login"))

    # Dati personali presi dall'ultimo ordine
    nome, cognome, telefono = query("""
        SELECT nome, cognome, telefono
        FROM ordini
        WHERE id_persona = %s
        ORDER BY data_ordine DESC, id_ordine DESC
        LIMIT 1
    """, (session["id_persona"],), uno=True) or (None, None, None)

    return render_template(
        "account.html",
        email=persona[0], ruolo=persona[1],
        nome=nome, cognome=cognome, telefono=telefono
    )


# ---------------------------------------------------------------- ADMIN

@app.route("/admin")
@admin_required
def admin():

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT id_prodotto, nome, descrizione, prezzo, quantita, categoria
            FROM prodotti
            ORDER BY id_prodotto DESC
        """)
        prodotti = cursor.fetchall()

        # Statistiche del negozio
        cursor.execute("""
            SELECT
                (SELECT COALESCE(SUM(totale), 0) FROM ordini),
                (SELECT COUNT(*) FROM ordini),
                (SELECT COALESCE(SUM(quantita), 0) FROM righe_ordine),
                (SELECT COUNT(*) FROM persone
                 WHERE verificato = 1 AND (ruolo IS NULL OR ruolo <> 'gestore'))
        """)
        fatturato, numero_ordini, prodotti_venduti, numero_clienti = cursor.fetchone()

    return render_template(
        "admin.html",
        prodotti=prodotti,
        fatturato=fatturato,
        numero_ordini=numero_ordini,
        prodotti_venduti=prodotti_venduti,
        numero_clienti=numero_clienti
    )


@app.route("/admin/ordini")
@admin_required
def gestione_ordini():
    chiavi = ("id", "nome", "cognome", "email", "data", "totale", "stato",
              "indirizzo", "citta", "cap", "provincia", "telefono")
    lista_ordini = []

    with db() as (conn, cursor):
        cursor.execute("""
            SELECT o.id_ordine, o.nome, o.cognome, p.username,
                   o.data_ordine, o.totale, o.stato,
                   o.indirizzo, o.citta, o.cap, o.provincia, o.telefono
            FROM ordini o
            JOIN persone p ON o.id_persona = p.id_persona
            ORDER BY o.data_ordine DESC, o.id_ordine DESC
        """)

        for ordine in cursor.fetchall():
            cursor.execute("""
                SELECT nome_prodotto, quantita, prezzo_unitario
                FROM righe_ordine WHERE id_ordine = %s
            """, (ordine[0],))

            lista_ordini.append({**dict(zip(chiavi, ordine)), "prodotti": cursor.fetchall()})

    return render_template("gestione_ordini.html", ordini=lista_ordini)


@app.route("/admin/ordine/<int:id_ordine>/stato", methods=["POST"])
@admin_required
def modifica_stato_ordine(id_ordine):
    stato = request.form.get("stato", "")

    if stato not in ["In preparazione", "Spedito", "Consegnato"]:
        flash("Stato dell'ordine non valido.")

    elif esegui("UPDATE ordini SET stato = %s WHERE id_ordine = %s", (stato, id_ordine)) > 0:
        flash("Stato dell'ordine aggiornato correttamente.")

    else:
        flash("Ordine non trovato.")

    return redirect(url_for("gestione_ordini"))


def leggi_dati_prodotto():
    """Legge e valida i campi del form prodotto; None se non validi."""
    nome = request.form.get("nome", "").strip()
    descrizione = request.form.get("descrizione", "").strip()
    prezzo = request.form.get("prezzo", "")
    quantita = request.form.get("quantita", "")

    if not nome or not prezzo or not quantita:
        flash("Compila tutti i campi obbligatori.")
        return None

    try:
        prezzo = float(prezzo)
        quantita = int(quantita)

        if prezzo < 0 or quantita < 0:
            raise ValueError

    except ValueError:
        flash("Prezzo o quantità non validi.")
        return None

    return nome, descrizione, prezzo, quantita


def leggi_immagine(campo):
    """Restituisce (bytes, mimetype), (None, None) se assente, False se non è un'immagine."""
    file = request.files.get(campo)

    if file and file.filename:
        if not file.mimetype.startswith("image/"):
            flash("Il file deve essere un'immagine.")
            return False
        return file.read(), file.mimetype

    return None, None


@app.route("/admin/prodotto/nuovo", methods=["POST"])
@admin_required
def nuovo_prodotto():
    categoria = request.form.get("categoria", "")

    if categoria not in CATEGORIE_NOMI:
        categoria = None

    dati = leggi_dati_prodotto()

    if dati is None:
        return redirect(url_for("admin"))

    immagine = leggi_immagine("immagine")

    if immagine is False:
        return redirect(url_for("admin"))

    esegui("""
        INSERT INTO prodotti
        (nome, descrizione, prezzo, quantita, immagine, tipo_immagine, categoria)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
    """, (*dati, *immagine, categoria))

    flash("Prodotto aggiunto correttamente!")
    return redirect(url_for("admin"))


@app.route("/admin/prodotto/<int:id_prodotto>/modifica", methods=["GET", "POST"])
@admin_required
def modifica_prodotto(id_prodotto):

    if request.method == "POST":
        dati = leggi_dati_prodotto()

        if dati is None:
            return redirect(url_for("admin"))

        immagine = leggi_immagine("immagine_file")

        if immagine is False:
            return redirect(url_for("admin"))

        campi = "nome = %s, descrizione = %s, prezzo = %s, quantita = %s"
        parametri = list(dati)

        if immagine[0] is not None:
            campi += ", immagine = %s, tipo_immagine = %s"
            parametri += list(immagine)

        if "categoria" in request.form:
            categoria = request.form.get("categoria", "")
            campi += ", categoria = %s"
            parametri.append(categoria if categoria in CATEGORIE_NOMI else None)

        esegui(
            "UPDATE prodotti SET " + campi + " WHERE id_prodotto = %s",
            (*parametri, id_prodotto)
        )

        flash("Prodotto modificato correttamente!")
        return redirect(url_for("admin"))

    prodotto = query("""
        SELECT id_prodotto, nome, descrizione, prezzo, quantita, categoria
        FROM prodotti WHERE id_prodotto = %s
    """, (id_prodotto,), uno=True)

    if prodotto is None:
        return "Prodotto non trovato", 404

    return render_template("modifica_prodotto.html", prodotto=prodotto)


@app.route("/admin/prodotto/<int:id_prodotto>/elimina", methods=["POST"])
@admin_required
def elimina_prodotto(id_prodotto):
    esegui("DELETE FROM prodotti WHERE id_prodotto = %s", (id_prodotto,))
    flash("Prodotto eliminato.")
    return redirect(url_for("admin"))


# ---------------------------------------------------------------- ALTRE PAGINE

@app.route("/form")
@login_required
def form():
    return redirect(url_for("dashboard"))


@app.route("/invia", methods=["POST"])
@login_required
def invia():
    nome = request.form.get("nome", "")
    messaggio = request.form.get("messaggio", "")

    return render_template("form.html", risultato=f"Nome: {nome} | Messaggio: {messaggio}")


@app.route("/server-records")
@login_required
def server_records():
    if request.args.get("id") == "flag":
        return "ciaooo"

    return "Parametro non valido", 400


@app.route("/chi-siamo")
def chi_siamo():
    return render_template("chi_siamo.html")


@app.route("/condizioni-vendita")
def condizioni_vendita():
    return render_template("condizioni_vendita.html")


@app.route("/privacy-cookie")
def privacy_cookie():
    return render_template("privacy_cookie.html")


@app.route("/api/dati", methods=["POST"])
@login_required
def dati():
    contenuto = request.get_json(silent=True)

    if contenuto is None:
        return jsonify({"errore": "Invia un JSON valido"}), 400

    return jsonify({"ricevuto": True, "dati": contenuto})


if __name__ == "__main__":
    app.run(debug=True)
