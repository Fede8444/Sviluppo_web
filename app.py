from flask import Flask, render_template, request, redirect, url_for, session, jsonify, flash, Response
from functools import wraps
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


def connetti_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="fvecchia"
    )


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

CATEGORIE_NOMI = dict(CATEGORIE)

CATEGORIE_NOMI = dict(CATEGORIE)


@app.context_processor
def dati_categorie():
    return {"categorie": CATEGORIE, "categorie_nomi": CATEGORIE_NOMI}


@app.before_request
def controllo_accesso():

    endpoint = request.endpoint

    if endpoint in ["login", "registrati", "password_dimenticata", "static"]:
        return

    if endpoint == "verifica":
        if (
            session.get("email_da_verificare")
            or session.get("login_da_verificare")
            or session.get("password_da_reimpostare")
        ):
            return
        return redirect(url_for("login"))

    if endpoint == "reimposta_password":
        if session.get("id_persona_reimposta"):
            return
        return redirect(url_for("password_dimenticata"))

    if endpoint == "rinvia_codice":
        if (
            session.get("email_da_verificare")
            or session.get("login_da_verificare")
            or session.get("password_da_reimpostare")
        ):
            return
        return redirect(url_for("login"))

    token = session.get("token")

    if not token or token not in token_validi:
        return redirect(url_for("login"))


def invia_email(destinatario, oggetto, messaggio):

    email = EmailMessage()
    email["Subject"] = oggetto
    email["From"] = email_config.email
    email["To"] = destinatario
    email.set_content(messaggio)

    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(
            email_config.email,
            email_config.password_email.replace(" ", "")
        )
        server.send_message(email)


def genera_codice():
    return str(secrets.randbelow(900000) + 100000)


def valida_password(password_inserita):
    return (
        len(password_inserita) >= 8
        and any(carattere.isupper() for carattere in password_inserita)
        and any(carattere.islower() for carattere in password_inserita)
        and any(carattere.isdigit() for carattere in password_inserita)
        and any(not carattere.isalnum() for carattere in password_inserita)
    )


def login_required(f):

    @wraps(f)
    def decoratore(*args, **kwargs):

        token = session.get("token")

        if not token or token not in token_validi:
            return redirect(url_for("login"))

        return f(*args, **kwargs)

    return decoratore


def admin_required(f):

    @wraps(f)
    @login_required
    def decoratore(*args, **kwargs):

        conn = connetti_db()
        cursor = conn.cursor()

        try:
            cursor.execute(
                "SELECT ruolo FROM persone WHERE id_persona = %s",
                (session["id_persona"],)
            )

            risultato = cursor.fetchone()

        finally:
            cursor.close()
            conn.close()

        if risultato is None or risultato[0] != "gestore":
            return redirect(url_for("dashboard"))

        return f(*args, **kwargs)

    return decoratore


@app.route("/registrati", methods=["GET", "POST"])
def registrati():

    errore = None

    if request.method == "POST":

        username = request.form.get("username", "").strip().lower()
        password_inserita = request.form.get("password", "")

        if not username or not password_inserita:

            errore = "Compila tutti i campi!"

        elif not valida_password(password_inserita):

            errore = (
                "La password deve contenere almeno 8 caratteri, "
                "una lettera maiuscola, una minuscola, un numero "
                "e un carattere speciale."
            )

        else:

            password_hash = hashlib.sha256(
                password_inserita.encode()
            ).hexdigest()

            conn = connetti_db()
            cursor = conn.cursor()

            try:

                cursor.execute(
                    "SELECT id_persona, verificato FROM persone WHERE username = %s",
                    (username,)
                )

                persona = cursor.fetchone()

                if persona is not None and persona[1] == 1:

                    errore = "Questa email è già registrata!"

                else:

                    codice = genera_codice()
                    scadenza = datetime.now() + timedelta(minutes=10)

                    if persona is None:

                        cursor.execute("""
                            INSERT INTO persone
                            (username, pass, verificato, codice_verifica, scadenza_codice)
                            VALUES (%s, %s, 0, %s, %s)
                        """, (
                            username,
                            password_hash,
                            codice,
                            scadenza
                        ))

                    else:

                        cursor.execute("""
                            UPDATE persone
                            SET pass = %s,
                                codice_verifica = %s,
                                scadenza_codice = %s
                            WHERE username = %s
                        """, (
                            password_hash,
                            codice,
                            scadenza,
                            username
                        ))

                    conn.commit()

                    token = session.pop("token", None)

                    if token:
                        token_validi.discard(token)

                    session.pop("id_persona", None)
                    session.pop("ruolo", None)
                    session.pop("login_da_verificare", None)
                    session.pop("email_da_verificare", None)
                    session.pop("password_da_reimpostare", None)
                    session.pop("id_persona_reimposta", None)

                    session["email_da_verificare"] = username

            finally:
                cursor.close()
                conn.close()

            if errore is None:

                try:

                    invia_email(
                        username,
                        "Conferma il tuo account",
                        "Il tuo codice di verifica è: " + codice +
                        "\n\nIl codice scade dopo 10 minuti."
                    )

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

    if not email and not id_persona_login and not id_persona_reset:
        return redirect(url_for("login"))

    if request.method == "POST":

        codice_inserito = request.form.get("codice", "").strip()

        conn = connetti_db()
        cursor = conn.cursor()

        try:

            if email:

                cursor.execute("""
                    SELECT id_persona, codice_verifica, scadenza_codice, ruolo
                    FROM persone
                    WHERE username = %s AND verificato = 0
                """, (email,))

            elif id_persona_login:

                cursor.execute("""
                    SELECT id_persona, codice_verifica, scadenza_codice, ruolo
                    FROM persone
                    WHERE id_persona = %s AND verificato = 1
                """, (id_persona_login,))

            else:

                cursor.execute("""
                    SELECT id_persona, codice_verifica, scadenza_codice, ruolo
                    FROM persone
                    WHERE id_persona = %s AND verificato = 1
                """, (id_persona_reset,))

            risultato = cursor.fetchone()

            if risultato is None or risultato[1] is None:

                errore = "Codice non disponibile."

            elif risultato[1] != codice_inserito:

                errore = "Codice non corretto!"

            elif risultato[2] is None or datetime.now() > risultato[2]:

                errore = "Il codice è scaduto."

            else:

                if email:

                    cursor.execute("""
                        UPDATE persone
                        SET verificato = 1,
                            codice_verifica = NULL,
                            scadenza_codice = NULL
                        WHERE id_persona = %s
                    """, (risultato[0],))

                else:

                    cursor.execute("""
                        UPDATE persone
                        SET codice_verifica = NULL,
                            scadenza_codice = NULL
                        WHERE id_persona = %s
                    """, (risultato[0],))

                conn.commit()

                id_persona = risultato[0]
                ruolo = risultato[3]

        finally:
            cursor.close()
            conn.close()

        if errore is None:

            if id_persona_reset:
                session.pop("password_da_reimpostare", None)
                session["id_persona_reimposta"] = id_persona_reset
                return redirect(url_for("reimposta_password"))

            session.pop("email_da_verificare", None)
            session.pop("login_da_verificare", None)

            token = secrets.token_urlsafe(32)
            token_validi.add(token)

            session["token"] = token
            session["id_persona"] = id_persona
            session["ruolo"] = ruolo

            if email:
                flash("Registrazione completata! Benvenuto su ElectroShop.")
            else:
                flash("Accesso effettuato correttamente!")

            if ruolo == "gestore":
                return redirect(url_for("admin"))

            return redirect(url_for("dashboard"))

    return render_template("verifica.html", errore=errore)


@app.route("/password-dimenticata", methods=["GET", "POST"])
def password_dimenticata():

    errore = None

    if request.method == "POST":

        username = request.form.get("username", "").strip().lower()

        if not username:
            errore = "Inserisci la tua email."

        else:

            conn = connetti_db()
            cursor = conn.cursor()

            try:
                cursor.execute("""
                    SELECT id_persona
                    FROM persone
                    WHERE username = %s AND verificato = 1
                """, (username,))

                persona = cursor.fetchone()

                if persona is None:
                    errore = "Non esiste un account verificato con questa email."

                else:
                    codice = genera_codice()
                    scadenza = datetime.now() + timedelta(minutes=10)

                    cursor.execute("""
                        UPDATE persone
                        SET codice_verifica = %s,
                            scadenza_codice = %s
                        WHERE id_persona = %s
                    """, (codice, scadenza, persona[0]))

                    conn.commit()

            finally:
                cursor.close()
                conn.close()

            if errore is None:
                session.pop("email_da_verificare", None)
                session.pop("login_da_verificare", None)
                session.pop("id_persona_reimposta", None)
                session["password_da_reimpostare"] = persona[0]

                try:
                    invia_email(
                        username,
                        "Reimpostazione password ElectroShop",
                        "Il tuo codice per reimpostare la password è: " + codice +
                        "\n\nIl codice scade dopo 10 minuti."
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
        conferma_password = request.form.get("conferma_password", "")

        if not valida_password(nuova_password):
            errore = (
                "La password deve contenere almeno 8 caratteri, "
                "una lettera maiuscola, una minuscola, un numero "
                "e un carattere speciale."
            )

        elif nuova_password != conferma_password:
            errore = "Le password non coincidono."

        else:
            password_hash = hashlib.sha256(
                nuova_password.encode()
            ).hexdigest()

            conn = connetti_db()
            cursor = conn.cursor()

            try:
                cursor.execute("""
                    UPDATE persone
                    SET pass = %s
                    WHERE id_persona = %s AND verificato = 1
                """, (password_hash, id_persona))

                conn.commit()

            finally:
                cursor.close()
                conn.close()

            session.pop("id_persona_reimposta", None)
            flash("Password modificata correttamente. Ora puoi accedere.")
            return redirect(url_for("login"))

    return render_template("reimposta_password.html", errore=errore)


@app.route("/rinvia-codice", methods=["POST"])
def rinvia_codice():

    email = session.get("email_da_verificare")
    id_persona_login = session.get("login_da_verificare")
    id_persona_reset = session.get("password_da_reimpostare")

    if not email and not id_persona_login and not id_persona_reset:
        return redirect(url_for("login"))

    codice = genera_codice()
    scadenza = datetime.now() + timedelta(minutes=10)

    destinatario = None
    aggiornato = 0

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        if email:

            # Registrazione: account non ancora verificato
            destinatario = email

            cursor.execute("""
                UPDATE persone
                SET codice_verifica = %s,
                    scadenza_codice = %s
                WHERE username = %s AND verificato = 0
            """, (codice, scadenza, email))

            aggiornato = cursor.rowcount

        else:

            # Login o reset password: account già verificato
            id_persona = id_persona_login or id_persona_reset

            cursor.execute("""
                SELECT username
                FROM persone
                WHERE id_persona = %s AND verificato = 1
            """, (id_persona,))

            persona = cursor.fetchone()

            if persona is not None:

                destinatario = persona[0]

                cursor.execute("""
                    UPDATE persone
                    SET codice_verifica = %s,
                        scadenza_codice = %s
                    WHERE id_persona = %s
                """, (codice, scadenza, id_persona))

                aggiornato = cursor.rowcount

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    if aggiornato == 0 or destinatario is None:

        return render_template(
            "verifica.html",
            errore="Non è possibile inviare un nuovo codice."
        )

    try:

        invia_email(
            destinatario,
            "Nuovo codice di verifica",
            "Il tuo nuovo codice è: " + codice +
            "\n\nIl codice scade dopo 10 minuti."
        )

        flash("Nuovo codice inviato!")

        return redirect(url_for("verifica"))

    except Exception as e:

        print("Errore invio email:", e)

        return render_template(
            "verifica.html",
            errore="Errore durante l'invio. Riprova."
        )


@app.route("/login", methods=["GET", "POST"])
def login():

    errore = None

    if request.method == "POST":

        username = request.form.get("username", "").strip().lower()
        password_inserita = request.form.get("password", "")

        password_hash = hashlib.sha256(
            password_inserita.encode()
        ).hexdigest()

        conn = connetti_db()
        cursor = conn.cursor()

        try:

            cursor.execute("""
                SELECT id_persona, pass, verificato
                FROM persone
                WHERE username = %s
            """, (username,))

            persona = cursor.fetchone()

        finally:
            cursor.close()
            conn.close()

        if persona is None:

            errore = "Email non registrata!"

        elif persona[1] != password_hash:

            errore = "Password non corretta!"

        elif persona[2] == 0:

            errore = "Devi prima verificare la tua email!"

        else:

            codice = genera_codice()
            scadenza = datetime.now() + timedelta(minutes=10)

            conn = connetti_db()
            cursor = conn.cursor()

            try:

                cursor.execute("""
                    UPDATE persone
                    SET codice_verifica = %s,
                        scadenza_codice = %s
                    WHERE id_persona = %s
                """, (codice, scadenza, persona[0]))

                conn.commit()

            finally:
                cursor.close()
                conn.close()

            token = session.pop("token", None)

            if token:
                token_validi.discard(token)

            session.pop("id_persona", None)
            session.pop("ruolo", None)
            session.pop("email_da_verificare", None)
            session.pop("login_da_verificare", None)

            session["login_da_verificare"] = persona[0]

            try:

                invia_email(
                    username,
                    "Codice di sicurezza per il login",
                    "Il tuo codice di sicurezza è: " + codice +
                    "\n\nIl codice scade dopo 10 minuti."
                )

                return redirect(url_for("verifica"))

            except Exception as e:

                print("Errore invio email:", e)

                session.pop("login_da_verificare", None)

                errore = "Non è stato possibile inviare il codice."

    return render_template("login.html", errore=errore)


@app.route("/")
def home():
    return redirect(url_for("dashboard", **request.args))


def leggi_prezzo(valore):

    valore = valore.strip().replace(",", ".")

    if not valore:
        return None

    try:
        numero = float(valore)
    except ValueError:
        return None

    if 0 <= numero < 10**9:
        return numero

    return None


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

    condizioni = []
    parametri = []

    if ricerca:
        condizioni.append("(nome LIKE %s OR descrizione LIKE %s)")
        parametri.append("%" + ricerca + "%")
        parametri.append("%" + ricerca + "%")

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

    query = """
        SELECT id_prodotto, nome, descrizione, prezzo, quantita
        FROM prodotti
    """

    if condizioni:
        query += " WHERE " + " AND ".join(condizioni)

    query += " ORDER BY " + ordinamenti[ordine]

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute(query, tuple(parametri))
        prodotti = cursor.fetchall()

        # Recupera gli ID dei prodotti salvati nei preferiti
        cursor.execute("""
            SELECT id_prodotto
            FROM preferiti
            WHERE id_persona = %s
        """, (session["id_persona"],))

        preferiti_ids = {riga[0] for riga in cursor.fetchall()}

    finally:
        cursor.close()
        conn.close()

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
    
@app.route("/preferiti")
@login_required
def preferiti():

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            SELECT p.id_prodotto, p.nome, p.descrizione,
                   p.prezzo, p.quantita
            FROM preferiti f
            JOIN prodotti p ON f.id_prodotto = p.id_prodotto
            WHERE f.id_persona = %s
            ORDER BY f.id_preferito DESC
        """, (session["id_persona"],))

        prodotti = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template("preferiti.html", prodotti=prodotti)


@app.route("/preferiti/toggle/<int:id_prodotto>", methods=["POST"])
@login_required
def toggle_preferito(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            SELECT id_preferito
            FROM preferiti
            WHERE id_persona = %s AND id_prodotto = %s
        """, (session["id_persona"], id_prodotto))

        presente = cursor.fetchone()

        if presente:
            cursor.execute("""
                DELETE FROM preferiti
                WHERE id_persona = %s AND id_prodotto = %s
            """, (session["id_persona"], id_prodotto))

            flash("Prodotto rimosso dai preferiti.")

        else:
            cursor.execute("""
                SELECT id_prodotto
                FROM prodotti
                WHERE id_prodotto = %s
            """, (id_prodotto,))

            prodotto = cursor.fetchone()

            if prodotto is None:
                return "Prodotto non trovato", 404

            cursor.execute("""
                INSERT INTO preferiti (id_persona, id_prodotto)
                VALUES (%s, %s)
            """, (session["id_persona"], id_prodotto))

            flash("Prodotto aggiunto ai preferiti!")

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    # Accetta solo destinazioni interne al sito
    destinazione = request.form.get("next", "")

    if (
        not destinazione.startswith("/")
        or destinazione.startswith("//")
        or "\\" in destinazione
    ):
        destinazione = url_for("dashboard")

    return redirect(destinazione)
    
@app.route("/ordini")
@login_required
def ordini():

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            SELECT id_ordine, data_ordine, totale, stato
            FROM ordini
            WHERE id_persona = %s
            ORDER BY data_ordine DESC, id_ordine DESC
        """, (session["id_persona"],))

        lista_ordini = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "ordini.html",
        ordini=lista_ordini
    )
    

@app.route("/account")
@login_required
def account():

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        # Recupera email e ruolo dell'account
        cursor.execute("""
            SELECT username, ruolo
            FROM persone
            WHERE id_persona = %s
        """, (session["id_persona"],))

        persona = cursor.fetchone()

        if persona is None:
            session.clear()
            return redirect(url_for("login"))

        email = persona[0]
        ruolo = persona[1]

        # Recupera i dati personali dall'ultimo ordine
        cursor.execute("""
            SELECT nome, cognome, telefono
            FROM ordini
            WHERE id_persona = %s
            ORDER BY data_ordine DESC, id_ordine DESC
            LIMIT 1
        """, (session["id_persona"],))

        ultimo_ordine = cursor.fetchone()

        if ultimo_ordine:
            nome = ultimo_ordine[0]
            cognome = ultimo_ordine[1]
            telefono = ultimo_ordine[2]
        else:
            nome = None
            cognome = None
            telefono = None

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "account.html",
        email=email,
        ruolo=ruolo,
        nome=nome,
        cognome=cognome,
        telefono=telefono
    )



@app.route("/prodotto/<int:id_prodotto>")
@login_required
def dettaglio_prodotto(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            SELECT id_prodotto, nome, descrizione, prezzo, quantita
            FROM prodotti
            WHERE id_prodotto = %s
        """, (id_prodotto,))

        prodotto = cursor.fetchone()

        if prodotto is None:
            return "Prodotto non trovato", 404

        cursor.execute("""
            SELECT AVG(voto), COUNT(*)
            FROM recensioni
            WHERE id_prodotto = %s
        """, (id_prodotto,))

        riepilogo = cursor.fetchone()

        media_voti = float(riepilogo[0]) if riepilogo[0] is not None else 0
        numero_recensioni = riepilogo[1]

        cursor.execute("""
            SELECT r.voto, r.commento, r.data_recensione, p.username
            FROM recensioni r
            JOIN persone p ON r.id_persona = p.id_persona
            WHERE r.id_prodotto = %s
            ORDER BY r.data_recensione DESC
        """, (id_prodotto,))

        recensioni = cursor.fetchall()

        cursor.execute("""
            SELECT id_recensione
            FROM recensioni
            WHERE id_prodotto = %s AND id_persona = %s
        """, (id_prodotto, session["id_persona"]))

        recensione_utente = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "prodotto.html",
        prodotto=prodotto,
        media_voti=media_voti,
        numero_recensioni=numero_recensioni,
        recensioni=recensioni,
        recensione_utente=recensione_utente
    )


@app.route("/prodotto/<int:id_prodotto>/recensione", methods=["POST"])
@login_required
def aggiungi_recensione(id_prodotto):

    voto = request.form.get("voto", "")
    commento = request.form.get("commento", "").strip()

    try:
        voto = int(voto)

        if voto < 1 or voto > 5:
            raise ValueError

    except ValueError:
        flash("Seleziona un voto valido da 1 a 5.")
        return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))

    if not commento:
        flash("Inserisci un commento prima di pubblicare la recensione.")
        return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            SELECT id_prodotto
            FROM prodotti
            WHERE id_prodotto = %s
        """, (id_prodotto,))

        prodotto = cursor.fetchone()

        if prodotto is None:
            return "Prodotto non trovato", 404

        cursor.execute("""
            SELECT id_recensione
            FROM recensioni
            WHERE id_prodotto = %s AND id_persona = %s
        """, (id_prodotto, session["id_persona"]))

        recensione_esistente = cursor.fetchone()

        if recensione_esistente is not None:

            flash("Hai già pubblicato una recensione per questo prodotto.")

        else:

            cursor.execute("""
                INSERT INTO recensioni
                (id_prodotto, id_persona, voto, commento)
                VALUES (%s, %s, %s, %s)
            """, (
                id_prodotto,
                session["id_persona"],
                voto,
                commento
            ))

            conn.commit()

            flash("La tua recensione è stata pubblicata correttamente!")

    finally:
        cursor.close()
        conn.close()

    return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))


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

    return sum(
        (Decimal(str(a[2])) * a[3] for a in articoli),
        Decimal("0")
    )


@app.context_processor
def dati_carrello():

    id_persona = session.get("id_persona")

    if not id_persona or session.get("token") not in token_validi:
        return {"num_carrello": 0}

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            SELECT COALESCE(SUM(quantita), 0)
            FROM carrello
            WHERE id_persona = %s
        """, (id_persona,))

        totale = cursor.fetchone()[0]

    finally:
        cursor.close()
        conn.close()

    return {"num_carrello": int(totale)}


@app.route("/carrello")
@login_required
def carrello():

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        articoli = leggi_carrello(cursor, session["id_persona"])

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "carrello.html",
        articoli=articoli,
        totale=calcola_totale(articoli)
    )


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

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute(
            "SELECT quantita FROM prodotti WHERE id_prodotto = %s",
            (id_prodotto,)
        )

        prodotto = cursor.fetchone()

        if prodotto is None:
            return "Prodotto non trovato", 404

        disponibile = prodotto[0]

        if disponibile < 1:
            flash("Prodotto esaurito.")
            return redirect(url_for("dettaglio_prodotto", id_prodotto=id_prodotto))

        cursor.execute("""
            SELECT quantita
            FROM carrello
            WHERE id_persona = %s AND id_prodotto = %s
        """, (session["id_persona"], id_prodotto))

        presente = cursor.fetchone()

        nuova_quantita = (presente[0] if presente else 0) + quantita

        if nuova_quantita > disponibile:
            nuova_quantita = disponibile
            flash("Hai raggiunto la quantità massima disponibile.")

        if presente:
            cursor.execute("""
                UPDATE carrello
                SET quantita = %s
                WHERE id_persona = %s AND id_prodotto = %s
            """, (nuova_quantita, session["id_persona"], id_prodotto))
        else:
            cursor.execute("""
                INSERT INTO carrello (id_persona, id_prodotto, quantita)
                VALUES (%s, %s, %s)
            """, (session["id_persona"], id_prodotto, nuova_quantita))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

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

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute(
            "SELECT quantita FROM prodotti WHERE id_prodotto = %s",
            (id_prodotto,)
        )

        prodotto = cursor.fetchone()

        if prodotto is None or prodotto[0] < 1:
            cursor.execute("""
                DELETE FROM carrello
                WHERE id_persona = %s AND id_prodotto = %s
            """, (session["id_persona"], id_prodotto))

            flash("Il prodotto non è più disponibile ed è stato rimosso.")

        else:

            if quantita > prodotto[0]:
                quantita = prodotto[0]
                flash("Quantità ridotta al massimo disponibile.")

            cursor.execute("""
                UPDATE carrello
                SET quantita = %s
                WHERE id_persona = %s AND id_prodotto = %s
            """, (quantita, session["id_persona"], id_prodotto))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    return redirect(url_for("carrello"))


@app.route("/carrello/rimuovi/<int:id_prodotto>", methods=["POST"])
@login_required
def rimuovi_dal_carrello(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            DELETE FROM carrello
            WHERE id_persona = %s AND id_prodotto = %s
        """, (session["id_persona"], id_prodotto))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    flash("Prodotto rimosso dal carrello.")

    return redirect(url_for("carrello"))


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():

    id_persona = session["id_persona"]
    errore = None
    dati = {}

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        articoli = leggi_carrello(cursor, id_persona)

        if not articoli:
            flash("Il tuo carrello è vuoto.")
            return redirect(url_for("carrello"))

        for a in articoli:
            if a[3] > a[4]:
                flash(
                    "«" + a[1] + "» non è disponibile nella quantità "
                    "richiesta. Modifica il carrello."
                )
                return redirect(url_for("carrello"))

        totale = calcola_totale(articoli)

        if request.method == "POST":

            dati = request.form

            nome = dati.get("nome", "").strip()
            cognome = dati.get("cognome", "").strip()
            indirizzo = dati.get("indirizzo", "").strip()
            citta = dati.get("citta", "").strip()
            cap = dati.get("cap", "").strip()
            provincia = dati.get("provincia", "").strip().upper()
            telefono = dati.get("telefono", "").strip()

            cifre_telefono = sum(c.isdigit() for c in telefono)

            if not all([nome, cognome, indirizzo, citta, cap, provincia, telefono]):
                errore = "Compila tutti i campi obbligatori."

            elif not (cap.isdigit() and len(cap) == 5):
                errore = "Il CAP deve essere di 5 cifre."

            elif not (len(provincia) == 2 and provincia.isalpha()):
                errore = "Inserisci la sigla della provincia (2 lettere)."

            elif cifre_telefono < 6 or not all(
                c.isdigit() or c in "+ -" for c in telefono
            ):
                errore = "Numero di telefono non valido."

            else:

                cursor.execute("""
                    INSERT INTO ordini
                    (id_persona, nome, cognome, indirizzo, citta,
                     cap, provincia, telefono, totale)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (
                    id_persona, nome, cognome, indirizzo, citta,
                    cap, provincia, telefono, totale
                ))

                id_ordine = cursor.lastrowid

                for a in articoli:

                    # Scala il magazzino solo se c'è ancora abbastanza quantità
                    cursor.execute("""
                        UPDATE prodotti
                        SET quantita = quantita - %s
                        WHERE id_prodotto = %s AND quantita >= %s
                    """, (a[3], a[0], a[3]))

                    if cursor.rowcount == 0:
                        conn.rollback()
                        flash(
                            "«" + a[1] + "» non è più disponibile nella "
                            "quantità richiesta."
                        )
                        return redirect(url_for("carrello"))

                    cursor.execute("""
                        INSERT INTO righe_ordine
                        (id_ordine, id_prodotto, nome_prodotto,
                         quantita, prezzo_unitario)
                        VALUES (%s, %s, %s, %s, %s)
                    """, (id_ordine, a[0], a[1], a[3], a[2]))

                cursor.execute(
                    "DELETE FROM carrello WHERE id_persona = %s",
                    (id_persona,)
                )

                conn.commit()

                return redirect(url_for("ordine_confermato", id_ordine=id_ordine))

    except Exception:
        conn.rollback()
        raise

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "checkout.html",
        articoli=articoli,
        totale=totale,
        errore=errore,
        dati=dati
    )


@app.route("/ordine/<int:id_ordine>")
@login_required
def ordine_confermato(id_ordine):

    conn = connetti_db()
    cursor = conn.cursor()

    try:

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
            FROM righe_ordine
            WHERE id_ordine = %s
        """, (id_ordine,))

        righe = cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

    return render_template("ordine_confermato.html", ordine=ordine, righe=righe)


@app.route("/immagine/<int:id_prodotto>")
@login_required
def immagine_prodotto(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            SELECT immagine, tipo_immagine
            FROM prodotti
            WHERE id_prodotto = %s
        """, (id_prodotto,))

        risultato = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    if risultato is None or risultato[0] is None:
        return "", 404

    return Response(
        risultato[0],
        mimetype=risultato[1] or "application/octet-stream"
    )


@app.route("/admin")
@admin_required
def admin():

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        # Recupera tutti i prodotti
        cursor.execute("""
            SELECT id_prodotto, nome, descrizione, prezzo, quantita, categoria
            FROM prodotti
            ORDER BY id_prodotto DESC
        """)

        prodotti = cursor.fetchall()

        # Recupera le statistiche del negozio
        cursor.execute("""
            SELECT
                (SELECT COALESCE(SUM(totale), 0)
                 FROM ordini),

                (SELECT COUNT(*)
                 FROM ordini),

                (SELECT COALESCE(SUM(quantita), 0)
                 FROM righe_ordine),

                (SELECT COUNT(*)
                 FROM persone
                 WHERE verificato = 1
                 AND (ruolo IS NULL OR ruolo <> 'gestore'))
        """)

        statistiche = cursor.fetchone()

        fatturato = statistiche[0]
        numero_ordini = statistiche[1]
        prodotti_venduti = statistiche[2]
        numero_clienti = statistiche[3]

    finally:
        cursor.close()
        conn.close()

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

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            SELECT o.id_ordine, o.nome, o.cognome, p.username,
                   o.data_ordine, o.totale, o.stato,
                   o.indirizzo, o.citta, o.cap, o.provincia, o.telefono
            FROM ordini o
            JOIN persone p ON o.id_persona = p.id_persona
            ORDER BY o.data_ordine DESC, o.id_ordine DESC
        """)

        risultati = cursor.fetchall()

        lista_ordini = []

        for ordine in risultati:

            cursor.execute("""
                SELECT nome_prodotto, quantita, prezzo_unitario
                FROM righe_ordine
                WHERE id_ordine = %s
            """, (ordine[0],))

            prodotti_ordine = cursor.fetchall()

            lista_ordini.append({
                "id": ordine[0],
                "nome": ordine[1],
                "cognome": ordine[2],
                "email": ordine[3],
                "data": ordine[4],
                "totale": ordine[5],
                "stato": ordine[6],
                "indirizzo": ordine[7],
                "citta": ordine[8],
                "cap": ordine[9],
                "provincia": ordine[10],
                "telefono": ordine[11],
                "prodotti": prodotti_ordine
            })

    finally:
        cursor.close()
        conn.close()

    return render_template(
        "gestione_ordini.html",
        ordini=lista_ordini
    )


@app.route("/admin/ordine/<int:id_ordine>/stato", methods=["POST"])
@admin_required
def modifica_stato_ordine(id_ordine):

    stato = request.form.get("stato", "")

    stati_validi = [
        "In preparazione",
        "Spedito",
        "Consegnato"
    ]

    if stato not in stati_validi:
        flash("Stato dell'ordine non valido.")
        return redirect(url_for("gestione_ordini"))

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            UPDATE ordini
            SET stato = %s
            WHERE id_ordine = %s
        """, (stato, id_ordine))

        conn.commit()

        if cursor.rowcount > 0:
            flash("Stato dell'ordine aggiornato correttamente.")
        else:
            flash("Ordine non trovato.")

    finally:
        cursor.close()
        conn.close()

    return redirect(url_for("gestione_ordini"))



@app.route("/admin/prodotto/nuovo", methods=["POST"])
@admin_required
def nuovo_prodotto():

    nome = request.form.get("nome", "").strip()
    descrizione = request.form.get("descrizione", "").strip()
    prezzo = request.form.get("prezzo", "")
    quantita = request.form.get("quantita", "")

    categoria = request.form.get("categoria", "")

    if categoria not in CATEGORIE_NOMI:
        categoria = None

    if not nome or not prezzo or not quantita:

        flash("Compila tutti i campi obbligatori.")

        return redirect(url_for("admin"))

    try:

        prezzo = float(prezzo)
        quantita = int(quantita)

        if prezzo < 0 or quantita < 0:
            raise ValueError

    except ValueError:

        flash("Prezzo o quantità non validi.")

        return redirect(url_for("admin"))

    file = request.files.get("immagine")

    immagine = None
    tipo_immagine = None

    if file and file.filename:

        if not file.mimetype.startswith("image/"):

            flash("Il file deve essere un'immagine.")

            return redirect(url_for("admin"))

        immagine = file.read()
        tipo_immagine = file.mimetype

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute("""
            INSERT INTO prodotti
            (nome, descrizione, prezzo, quantita, immagine, tipo_immagine, categoria)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (
            nome,
            descrizione,
            prezzo,
            quantita,
            immagine,
            tipo_immagine,
            categoria
        ))

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    flash("Prodotto aggiunto correttamente!")

    return redirect(url_for("admin"))


@app.route("/admin/prodotto/<int:id_prodotto>/modifica", methods=["GET", "POST"])
@admin_required
def modifica_prodotto(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    if request.method == "POST":

        nome = request.form.get("nome", "").strip()
        descrizione = request.form.get("descrizione", "").strip()
        prezzo = request.form.get("prezzo", "")
        quantita = request.form.get("quantita", "")

        if not nome or not prezzo or not quantita:

            flash("Compila tutti i campi obbligatori.")

            cursor.close()
            conn.close()

            return redirect(url_for("admin"))

        try:

            prezzo = float(prezzo)
            quantita = int(quantita)

            if prezzo < 0 or quantita < 0:
                raise ValueError

        except ValueError:

            flash("Prezzo o quantità non validi.")

            cursor.close()
            conn.close()

            return redirect(url_for("admin"))

        file = request.files.get("immagine_file")

        if file and file.filename:

            if not file.mimetype.startswith("image/"):

                flash("Il file deve essere un'immagine.")

                cursor.close()
                conn.close()

                return redirect(url_for("admin"))

            cursor.execute("""
                UPDATE prodotti
                SET nome = %s,
                    descrizione = %s,
                    prezzo = %s,
                    quantita = %s,
                    immagine = %s,
                    tipo_immagine = %s
                WHERE id_prodotto = %s
            """, (
                nome,
                descrizione,
                prezzo,
                quantita,
                file.read(),
                file.mimetype,
                id_prodotto
            ))

        else:

            cursor.execute("""
                UPDATE prodotti
                SET nome = %s,
                    descrizione = %s,
                    prezzo = %s,
                    quantita = %s
                WHERE id_prodotto = %s
            """, (
                nome,
                descrizione,
                prezzo,
                quantita,
                id_prodotto
            ))

        if "categoria" in request.form:

            categoria = request.form.get("categoria", "")

            if categoria not in CATEGORIE_NOMI:
                categoria = None

            cursor.execute("""
                UPDATE prodotti
                SET categoria = %s
                WHERE id_prodotto = %s
            """, (categoria, id_prodotto))

        conn.commit()

        cursor.close()
        conn.close()

        flash("Prodotto modificato correttamente!")

        return redirect(url_for("admin"))

    try:

        cursor.execute("""
            SELECT id_prodotto, nome, descrizione, prezzo, quantita, categoria
            FROM prodotti
            WHERE id_prodotto = %s
        """, (id_prodotto,))

        prodotto = cursor.fetchone()

    finally:
        cursor.close()
        conn.close()

    if prodotto is None:
        return "Prodotto non trovato", 404

    return render_template("modifica_prodotto.html", prodotto=prodotto)


@app.route("/admin/prodotto/<int:id_prodotto>/elimina", methods=["POST"])
@admin_required
def elimina_prodotto(id_prodotto):

    conn = connetti_db()
    cursor = conn.cursor()

    try:

        cursor.execute(
            "DELETE FROM prodotti WHERE id_prodotto = %s",
            (id_prodotto,)
        )

        conn.commit()

    finally:
        cursor.close()
        conn.close()

    flash("Prodotto eliminato.")

    return redirect(url_for("admin"))


@app.route("/form")
@login_required
def form():

    return redirect(url_for("dashboard"))


@app.route("/invia", methods=["POST"])
@login_required
def invia():

    nome = request.form.get("nome", "")
    messaggio = request.form.get("messaggio", "")

    risultato = f"Nome: {nome} | Messaggio: {messaggio}"

    return render_template("form.html", risultato=risultato)


@app.route("/server-records")
@login_required
def server_records():

    valore = request.args.get("id")

    if valore == "flag":
        return "ciaooo"

    return "Parametro non valido", 400


@app.route('/chi-siamo')
def chi_siamo():
    return render_template('chi_siamo.html')


@app.route('/condizioni-vendita')
def condizioni_vendita():
    return render_template('condizioni_vendita.html')


@app.route('/privacy-cookie')
def privacy_cookie():
    return render_template('privacy_cookie.html')


@app.route("/api/dati", methods=["POST"])
@login_required
def dati():

    contenuto = request.get_json(silent=True)

    if contenuto is None:
        return jsonify({"errore": "Invia un JSON valido"}), 400

    return jsonify({
        "ricevuto": True,
        "dati": contenuto
    })


@app.route("/logout")
@login_required
def logout():

    token = session.pop("token", None)

    if token:
        token_validi.discard(token)

    session.clear()

    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
