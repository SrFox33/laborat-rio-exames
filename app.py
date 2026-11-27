import hmac
import hashlib
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import date, datetime, time as datetime_time, timedelta
from functools import wraps
from pathlib import Path

from flask import Flask, g, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
INSTANCE = ROOT / "instance"
DEMO_EMAILS = {
    "paciente": "paciente@demo.local",
    "recepcao": "recepcao@demo.local",
    "rh": "rh@demo.local",
    "laboratorio central": "laboratorio.central@demo.local",
    "laboratorio parceiro": "laboratorio.parceiro@demo.local",
}
EXAM_TYPES = {
    "Hemograma completo": "Siga as orientações informadas pela equipe no agendamento.",
    "Glicemia": "Confirme com a equipe se há necessidade de preparo ou jejum.",
    "Urina tipo 1": "Confirme com a equipe as orientações para coleta da amostra.",
    "Colesterol total": "Confirme com a equipe se há necessidade de preparo ou jejum.",
}
PATIENT_STATUSES = {
    "AGENDADO",
    "AGUARDANDO COLETA",
    "COLETADO",
    "AGUARDANDO ENVIO",
    "EM TRANSPORTE",
    "NÃO RECEBIDO",
    "RECEBIDO",
    "EM PROCESSAMENTO",
    "PENDÊNCIA",
    "CONCLUÍDO",
    "RESULTADO LIBERADO",
}
RECEPTION_STATUSES = {
    "AGENDADO",
    "AGUARDANDO COLETA",
    "COLETADO",
    "AGUARDANDO ENVIO",
    "EM TRANSPORTE",
    "PENDÊNCIA",
}
LAB_STATUSES = {
    "RECEBIDO",
    "NÃO RECEBIDO",
    "EM PROCESSAMENTO",
    "PENDÊNCIA",
    "CONCLUÍDO",
}
FINAL_STATUSES = {"CONCLUÍDO", "RESULTADO LIBERADO"}
LOGIN_ATTEMPTS = {}
PASSWORD_RESET_ATTEMPTS = {}


def now_local():
    return datetime.now().replace(second=0, microsecond=0)


def timestamp(value=None):
    return (value or now_local()).isoformat(timespec="minutes")


def valid_cpf(value):
    digits = re.sub(r"\D", "", value or "")
    if len(digits) != 11 or len(set(digits)) == 1:
        return False

    numbers = [int(digit) for digit in digits]
    first = (sum(number * weight for number, weight in zip(numbers[:9], range(10, 1, -1))) * 10) % 11
    first = 0 if first == 10 else first
    second = (sum(number * weight for number, weight in zip(numbers[:10], range(11, 1, -1))) * 10) % 11
    second = 0 if second == 10 else second
    return numbers[9:] == [first, second]


def mask_cpf(value):
    digits = re.sub(r"\D", "", value or "")
    return f"***.***.***-{digits[-2:]}" if len(digits) == 11 else "CPF não informado"


def create_app(test_config=None):
    INSTANCE.mkdir(exist_ok=True)
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get("DATABASE_PATH", str(INSTANCE / "laboratorio.sqlite3")),
        DEMO_PASSWORD=os.environ.get("DEMO_PASSWORD"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE") == "1",
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)

    with app.app_context():
        initialize_database(app)

    @app.teardown_appcontext
    def close_database(_error=None):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def home():
        return render_template("index.html")

    @app.get("/api/session")
    def get_session():
        user = authenticated_user()
        token = session.setdefault("csrf_token", secrets.token_urlsafe(32))
        return jsonify(csrf_token=token, user=public_user(user) if user else None)

    @app.post("/api/login")
    def login():
        if not csrf_is_valid():
            return api_error("Sessão expirada. Atualize a página e tente novamente.", 403)

        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados de acesso em formato JSON.", 400)

        remote = request.remote_addr or "local"
        blocked_until, attempts = LOGIN_ATTEMPTS.get(remote, (0, 0))
        if blocked_until > time.monotonic():
            return api_error("Muitas tentativas. Aguarde alguns minutos.", 429)

        email = str(payload.get("email", "")).strip().lower()
        password = str(payload.get("password", ""))
        row = get_db().execute(
            "SELECT * FROM users WHERE email = ? AND is_active = 1",
            (email,),
        ).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            attempts += 1
            LOGIN_ATTEMPTS[remote] = (
                (time.monotonic() + 300, 0) if attempts >= 5 else (0, attempts)
            )
            return api_error("E-mail ou senha inválidos.", 401)

        LOGIN_ATTEMPTS.pop(remote, None)
        start_session(row)
        return jsonify(user=public_user(row), csrf_token=session["csrf_token"])

    @app.post("/api/password-reset/request")
    @csrf_protected
    def request_patient_password_reset():
        payload = json_payload()
        if payload is None:
            return api_error("Envie o e-mail em formato JSON.", 400)

        remote = request.remote_addr or "local"
        blocked_until, attempts = PASSWORD_RESET_ATTEMPTS.get(remote, (0, 0))
        if blocked_until > time.monotonic():
            return jsonify(
                message="Se a conta elegível existir, as instruções serão disponibilizadas localmente."
            )

        email = str(payload.get("email", "")).strip().lower()
        row = get_db().execute(
            """
            SELECT id, email FROM users
            WHERE email = ? AND role = 'patient' AND is_active = 1
            """,
            (email,),
        ).fetchone()
        attempts += 1
        PASSWORD_RESET_ATTEMPTS[remote] = (
            (time.monotonic() + 300, 0) if attempts >= 5 else (0, attempts)
        )
        if row:
            token = secrets.token_urlsafe(32)
            created_at = now_local()
            connection = get_db()
            connection.execute(
                """
                UPDATE password_resets SET used_at = ?
                WHERE user_id = ? AND used_at IS NULL
                """,
                (timestamp(created_at), row["id"]),
            )
            connection.execute(
                """
                INSERT INTO password_resets (user_id, token_hash, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    row["id"],
                    hashlib.sha256(token.encode("utf-8")).hexdigest(),
                    timestamp(created_at),
                    timestamp(created_at + timedelta(minutes=20)),
                ),
            )
            connection.commit()
            print(
                "[RECUPERAÇÃO LOCAL] "
                f"Conta: {mask_email(row['email'])} | token: {token} | válido por 20 minutos.",
                flush=True,
            )
        return jsonify(
            message=(
                "Se a conta de paciente existir, as instruções serão disponibilizadas "
                "localmente no terminal do servidor."
            )
        )

    @app.post("/api/password-reset/complete")
    @csrf_protected
    def complete_patient_password_reset():
        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados em formato JSON.", 400)
        token = str(payload.get("token", "")).strip()
        password = str(payload.get("password", ""))
        if len(password) < 12:
            return api_error("A senha deve ter pelo menos 12 caracteres.", 400)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            """
            SELECT pr.id, pr.user_id
            FROM password_resets pr
            JOIN users u ON u.id = pr.user_id
            WHERE pr.token_hash = ? AND pr.used_at IS NULL
              AND pr.expires_at > ? AND u.role = 'patient' AND u.is_active = 1
            """,
            (token_hash, timestamp()),
        ).fetchone()
        if not row:
            connection.rollback()
            return api_error("Token inválido, expirado ou já utilizado.", 400)
        completed_at = timestamp()
        consumed = connection.execute(
            """
            UPDATE password_resets SET used_at = ?
            WHERE id = ? AND used_at IS NULL AND expires_at > ?
            """,
            (completed_at, row["id"], completed_at),
        ).rowcount
        if consumed != 1:
            connection.rollback()
            return api_error("Token inválido, expirado ou já utilizado.", 400)
        connection.execute(
            """
            UPDATE users
            SET password_hash = ?, auth_version = auth_version + 1
            WHERE id = ?
            """,
            (generate_password_hash(password), row["user_id"]),
        )
        connection.commit()
        session.clear()
        session["csrf_token"] = secrets.token_urlsafe(32)
        return jsonify(
            ok=True,
            csrf_token=session["csrf_token"],
            message="Senha redefinida. Entre usando a nova senha.",
        )

    @app.post("/api/account/change-password")
    @csrf_protected
    def change_account_password():
        user = authenticated_user()
        if user is None:
            return api_error("Autenticação necessária.", 401)
        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados em formato JSON.", 400)
        current_password = str(payload.get("current_password", ""))
        new_password = str(payload.get("new_password", ""))
        if not check_password_hash(user["password_hash"], current_password):
            return api_error("A senha temporária atual está incorreta.", 403)
        if len(new_password) < 12:
            return api_error("A nova senha deve ter pelo menos 12 caracteres.", 400)
        connection = get_db()
        connection.execute(
            """
            UPDATE users
            SET password_hash = ?, password_reset_required = 0,
                auth_version = auth_version + 1
            WHERE id = ?
            """,
            (generate_password_hash(new_password), user["id"]),
        )
        connection.commit()
        updated_user = connection.execute(
            "SELECT * FROM users WHERE id = ?", (user["id"],)
        ).fetchone()
        start_session(updated_user)
        return jsonify(
            user=public_user(updated_user),
            csrf_token=session["csrf_token"],
        )

    @app.get("/api/hr/staff")
    @require_roles("hr")
    def hr_staff():
        rows = get_db().execute(
            """
            SELECT u.id, u.name, u.email, u.role, u.lab_id, u.is_active,
                   u.password_reset_required, u.can_validate_results, l.name AS lab_name
            FROM users u LEFT JOIN labs l ON l.id = u.lab_id
            WHERE u.role IN ('reception', 'lab') AND u.is_hr = 0
            ORDER BY u.role, u.name
            """
        ).fetchall()
        labs = get_db().execute("SELECT id, name FROM labs ORDER BY name").fetchall()
        return jsonify(
            staff=[
                {
                    "id": row["id"],
                    "name": row["name"],
                    "email": row["email"],
                    "role": row["role"],
                    "lab_id": row["lab_id"],
                    "lab_name": row["lab_name"],
                    "is_active": bool(row["is_active"]),
                    "password_reset_required": bool(row["password_reset_required"]),
                    "can_validate_results": bool(row["can_validate_results"]),
                }
                for row in rows
            ],
            labs=[dict(row) for row in labs],
        )

    @app.post("/api/hr/staff")
    @require_roles("hr")
    @csrf_protected
    def create_staff_account():
        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados do funcionário em formato JSON.", 400)
        name = str(payload.get("name", "")).strip()
        email = str(payload.get("email", "")).strip().lower()
        role = str(payload.get("role", ""))
        lab_id = str(payload.get("lab_id", "")).strip() or None
        temporary_password = str(payload.get("temporary_password", ""))
        if len(name) < 3 or len(name) > 100:
            return api_error("Informe um nome válido para o funcionário.", 400)
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return api_error("Informe um e-mail válido.", 400)
        if role not in {"reception", "lab"}:
            return api_error("O RH só pode cadastrar contas de recepção ou laboratório.", 400)
        if len(temporary_password) < 12:
            return api_error("A senha temporária deve ter pelo menos 12 caracteres.", 400)
        if role == "lab" and not get_db().execute(
            "SELECT 1 FROM labs WHERE id = ?", (lab_id,)
        ).fetchone():
            return api_error("Selecione um laboratório válido.", 400)
        if role == "reception":
            lab_id = None

        staff_id = str(uuid.uuid4())
        connection = get_db()
        try:
            connection.execute(
                """
                INSERT INTO users (
                    id, name, email, role, password_hash, lab_id,
                    password_reset_required
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    staff_id,
                    name,
                    email,
                    role,
                    generate_password_hash(temporary_password),
                    lab_id,
                ),
            )
            add_account_audit(staff_id, f"Conta de {role} criada pelo RH.")
            connection.commit()
        except sqlite3.IntegrityError:
            connection.rollback()
            return api_error("Já existe uma conta com esse e-mail.", 409)
        return jsonify(ok=True, message="Conta criada; a pessoa deverá trocar a senha no primeiro acesso."), 201

    @app.patch("/api/hr/staff/<staff_id>/active")
    @require_roles("hr")
    @csrf_protected
    def set_staff_active(staff_id):
        payload = json_payload()
        if payload is None or not isinstance(payload.get("active"), bool):
            return api_error("Informe se a conta deve ficar ativa.", 400)
        connection = get_db()
        staff = connection.execute(
            """
            SELECT id, is_active FROM users
            WHERE id = ? AND role IN ('reception', 'lab') AND is_hr = 0
            """,
            (staff_id,),
        ).fetchone()
        if not staff:
            return api_error("Funcionário não encontrado.", 404)
        active = int(payload["active"])
        connection.execute(
            """
            UPDATE users
            SET is_active = ?, auth_version = auth_version + 1,
                password_reset_required = CASE WHEN ? = 1 THEN 1
                                               ELSE password_reset_required END
            WHERE id = ?
            """,
            (active, active, staff_id),
        )
        add_account_audit(
            staff_id,
            "Acesso de funcionário ativado pelo RH."
            if active
            else "Acesso de funcionário desativado pelo RH.",
        )
        connection.commit()
        return jsonify(ok=True)

    @app.post("/api/hr/staff/<staff_id>/temporary-password")
    @require_roles("hr")
    @csrf_protected
    def reset_staff_password(staff_id):
        payload = json_payload()
        if payload is None:
            return api_error("Envie a senha temporária em formato JSON.", 400)
        temporary_password = str(payload.get("temporary_password", ""))
        if len(temporary_password) < 12:
            return api_error("A senha temporária deve ter pelo menos 12 caracteres.", 400)
        connection = get_db()
        staff = connection.execute(
            """
            SELECT id FROM users
            WHERE id = ? AND role IN ('reception', 'lab')
              AND is_hr = 0 AND is_active = 1
            """,
            (staff_id,),
        ).fetchone()
        if not staff:
            return api_error("Funcionário ativo não encontrado.", 404)
        connection.execute(
            """
            UPDATE users
            SET password_hash = ?, password_reset_required = 1,
                auth_version = auth_version + 1
            WHERE id = ?
            """,
            (generate_password_hash(temporary_password), staff_id),
        )
        add_account_audit(staff_id, "Senha temporária redefinida pelo RH.")
        connection.commit()
        return jsonify(ok=True, message="Senha temporária definida; deverá ser trocada no próximo acesso.")

    @app.post("/api/register")
    def register_patient():
        if not csrf_is_valid():
            return api_error("Sessão expirada. Atualize a página e tente novamente.", 403)

        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados de cadastro em formato JSON.", 400)

        name = str(payload.get("name", "")).strip()
        email = str(payload.get("email", "")).strip().lower()
        cpf = re.sub(r"\D", "", str(payload.get("cpf", "")))
        phone = re.sub(r"[^\d+]", "", str(payload.get("phone", "")))[:20]
        password = str(payload.get("password", ""))
        if len(name) < 3 or len(name) > 100:
            return api_error("Informe um nome completo válido.", 400)
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            return api_error("Informe um e-mail válido.", 400)
        if not valid_cpf(cpf):
            return api_error("Informe um CPF válido.", 400)
        if len(password) < 12:
            return api_error("A senha deve ter pelo menos 12 caracteres.", 400)

        user_id = str(uuid.uuid4())
        try:
            get_db().execute(
                """
                INSERT INTO users (id, name, email, cpf, phone, role, password_hash)
                VALUES (?, ?, ?, ?, ?, 'patient', ?)
                """,
                (user_id, name, email, cpf, phone, generate_password_hash(password)),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            return api_error("Não foi possível criar a conta com esses dados.", 409)

        row = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        start_session(row)
        return jsonify(user=public_user(row), csrf_token=session["csrf_token"]), 201

    @app.post("/api/logout")
    def logout():
        if not csrf_is_valid():
            return api_error("Sessão expirada. Atualize a página e tente novamente.", 403)
        session.clear()
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
        return jsonify(ok=True, csrf_token=token)

    @app.get("/api/patient/exams")
    @require_roles("patient")
    def patient_exams():
        rows = get_db().execute(
            """
            SELECT e.*, l.name AS lab_name
            FROM exams e
            LEFT JOIN labs l ON l.id = e.lab_id
            WHERE e.patient_id = ?
            ORDER BY e.scheduled_at DESC
            """,
            (g.current_user["id"],),
        ).fetchall()
        return jsonify(exams=[patient_exam(row) for row in rows])

    @app.get("/api/patient/exam-types")
    @require_roles("patient")
    def patient_exam_types():
        return jsonify(exam_types=[
            {"name": name, "preparation": preparation}
            for name, preparation in EXAM_TYPES.items()
        ])

    @app.get("/api/patient/slots")
    @require_roles("patient")
    def patient_slots():
        day_value = request.args.get("date", "")
        try:
            selected = date.fromisoformat(day_value)
        except ValueError:
            return api_error("Selecione uma data válida.", 400)
        if selected <= date.today() or selected > date.today() + timedelta(days=30):
            return jsonify(slots=[])
        if selected.weekday() >= 5:
            return jsonify(slots=[])

        booked = {
            row["scheduled_at"]
            for row in get_db().execute(
                "SELECT scheduled_at FROM exams WHERE status = 'AGENDADO'"
            ).fetchall()
        }
        slots = []
        for hour in range(8, 17):
            for minute in (0, 30):
                if hour == 16 and minute == 30:
                    continue
                slot = datetime.combine(selected, datetime_time(hour, minute))
                if slot > now_local() and timestamp(slot) not in booked:
                    slots.append(slot.strftime("%H:%M"))
        return jsonify(slots=slots)

    @app.post("/api/patient/appointments")
    @require_roles("patient")
    @csrf_protected
    def create_appointment():
        payload = json_payload()
        if payload is None:
            return api_error("Envie os dados do agendamento em formato JSON.", 400)
        exam_type = str(payload.get("exam_type", "")).strip()
        if exam_type not in EXAM_TYPES:
            return api_error("Selecione um tipo de exame disponível.", 400)

        try:
            scheduled = datetime.fromisoformat(
                f"{payload.get('date', '')}T{payload.get('time', '')}"
            )
        except ValueError:
            return api_error("Selecione uma data e horário válidos.", 400)
        if (
            scheduled <= now_local()
            or scheduled.date() > date.today() + timedelta(days=30)
            or scheduled.weekday() >= 5
            or scheduled.time() not in {
                datetime_time(hour, minute)
                for hour in range(8, 17)
                for minute in (0, 30)
                if not (hour == 16 and minute == 30)
            }
        ):
            return api_error("Esse horário não está disponível.", 400)

        connection = get_db()
        if connection.execute(
            "SELECT 1 FROM exams WHERE scheduled_at = ? AND status = 'AGENDADO'",
            (timestamp(scheduled),),
        ).fetchone():
            return api_error("Esse horário acabou de ser reservado. Escolha outro.", 409)

        exam_id = str(uuid.uuid4())
        code = f"EX-{datetime.now():%y%m%d}-{secrets.token_hex(2).upper()}"
        try:
            connection.execute(
                """
                INSERT INTO exams (
                    id, code, patient_id, exam_type, scheduled_at, status,
                    expected_samples, received_samples
                ) VALUES (?, ?, ?, ?, ?, 'AGENDADO', 1, 0)
                """,
                (
                    exam_id,
                    code,
                    g.current_user["id"],
                    exam_type,
                    timestamp(scheduled),
                ),
            )
            add_audit(exam_id, "Agendamento solicitado pelo paciente.")
            connection.commit()
        except sqlite3.IntegrityError:
            connection.rollback()
            return api_error("Esse horário acabou de ser reservado. Escolha outro.", 409)
        row = connection.execute(
            """
            SELECT e.*, l.name AS lab_name
            FROM exams e LEFT JOIN labs l ON l.id = e.lab_id
            WHERE e.id = ?
            """,
            (exam_id,),
        ).fetchone()
        return jsonify(exam=patient_exam(row)), 201

    @app.get("/api/reception/exams")
    @require_roles("reception")
    def reception_exams():
        search = request.args.get("search", "").strip()[:100]
        status_filter = request.args.get("status", "")
        lab_filter = request.args.get("lab_id", "")
        date_filter = request.args.get("date", "")
        priority_filter = request.args.get("priority", "")
        if status_filter and status_filter not in PATIENT_STATUSES | {"ATRASADO"}:
            return api_error("Filtro de situação inválido.", 400)
        if lab_filter and not get_db().execute(
            "SELECT 1 FROM labs WHERE id = ?", (lab_filter,)
        ).fetchone():
            return api_error("Filtro de laboratório inválido.", 400)
        if date_filter:
            try:
                date.fromisoformat(date_filter)
            except ValueError:
                return api_error("Filtro de data inválido.", 400)
        if priority_filter not in {"", "0", "1"}:
            return api_error("Filtro de prioridade inválido.", 400)

        rows = get_db().execute(
            """
            SELECT e.*, u.name AS patient_name, u.cpf AS patient_cpf,
                   l.name AS lab_name
            FROM exams e
            JOIN users u ON u.id = e.patient_id
            LEFT JOIN labs l ON l.id = e.lab_id
            WHERE (? = '' OR u.name LIKE ? OR u.cpf LIKE ?
                   OR e.code LIKE ? OR e.exam_type LIKE ?)
              AND (? = '' OR e.status = ?)
              AND (? = '' OR e.lab_id = ?)
              AND (? = '' OR date(e.scheduled_at) = ?)
              AND (? = '' OR e.priority = ?)
            """,
            (
                search,
                f"%{search}%",
                f"%{search}%",
                f"%{search}%",
                f"%{search}%",
                "" if status_filter == "ATRASADO" else status_filter,
                "" if status_filter == "ATRASADO" else status_filter,
                lab_filter,
                lab_filter,
                date_filter,
                date_filter,
                priority_filter,
                int(priority_filter) if priority_filter else 0,
            ),
        ).fetchall()
        exams = [reception_exam(row) for row in rows]
        if status_filter == "ATRASADO":
            exams = [exam for exam in exams if exam["overdue"]]
        exams.sort(
            key=lambda item: (
                not item["priority"],
                not item["overdue"],
                item["expected_completion"] or "9999",
                item["scheduled_at"],
            )
        )
        return jsonify(exams=exams)

    @app.get("/api/reception/labs")
    @require_roles("reception")
    def reception_labs():
        rows = get_db().execute("SELECT id, name FROM labs ORDER BY name").fetchall()
        return jsonify(labs=[dict(row) for row in rows])

    @app.patch("/api/reception/exams/<exam_id>")
    @require_roles("reception")
    @csrf_protected
    def update_reception_exam(exam_id):
        payload = json_payload()
        if payload is None:
            return api_error("Envie as alterações em formato JSON.", 400)
        exam = get_db().execute("SELECT * FROM exams WHERE id = ?", (exam_id,)).fetchone()
        if not exam:
            return api_error("Exame não encontrado.", 404)
        if exam["status"] in FINAL_STATUSES:
            return api_error("Exames concluídos não podem ser alterados pela recepção.", 409)

        updates = {}
        if "status" in payload:
            if payload["status"] not in RECEPTION_STATUSES:
                return api_error("A recepção não pode definir esse status.", 400)
            updates["status"] = payload["status"]
        if "lab_id" in payload:
            lab_id = payload["lab_id"] or None
            if lab_id and not get_db().execute(
                "SELECT 1 FROM labs WHERE id = ?", (lab_id,)
            ).fetchone():
                return api_error("Laboratório selecionado não encontrado.", 400)
            if exam["received_at"] and lab_id != exam["lab_id"]:
                return api_error("Não é possível trocar o laboratório após o recebimento.", 409)
            updates["lab_id"] = lab_id
        if "scheduled_at" in payload:
            try:
                scheduled = datetime.fromisoformat(str(payload["scheduled_at"]))
            except ValueError:
                return api_error("Data de agendamento inválida.", 400)
            if scheduled <= now_local():
                return api_error("O novo agendamento deve ser futuro.", 400)
            updates["scheduled_at"] = timestamp(scheduled)
        if "occurrence" in payload:
            occurrence = str(payload["occurrence"]).strip()
            if len(occurrence) > 500:
                return api_error("A observação deve ter até 500 caracteres.", 400)
            updates["occurrence"] = occurrence or None
        if not updates:
            return api_error("Nenhuma alteração válida foi informada.", 400)

        if updates.get("status") == "EM TRANSPORTE" and not (
            updates.get("lab_id", exam["lab_id"])
        ):
            return api_error("Atribua um laboratório antes de registrar o transporte.", 400)
        if updates.get("status") in {"COLETADO", "AGUARDANDO ENVIO"} and not exam["collected_at"]:
            updates["collected_at"] = timestamp()
        if updates.get("status") == "EM TRANSPORTE" and not exam["sent_at"]:
            updates["sent_at"] = timestamp()

        assignments = ", ".join(f"{key} = ?" for key in updates)
        try:
            get_db().execute(
                f"UPDATE exams SET {assignments}, updated_at = ? WHERE id = ?",
                (*updates.values(), timestamp(), exam_id),
            )
            add_audit(exam_id, f"Recepção atualizou: {', '.join(updates.keys())}.")
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            return api_error("O horário selecionado já está reservado.", 409)
        return jsonify(ok=True)

    @app.get("/api/reception/exams/<exam_id>/history")
    @require_roles("reception")
    def reception_exam_history(exam_id):
        rows = get_db().execute(
            """
            SELECT a.action, a.created_at, u.name AS actor_name
            FROM audit_log a JOIN users u ON u.id = a.actor_id
            WHERE a.exam_id = ? ORDER BY a.id DESC
            """,
            (exam_id,),
        ).fetchall()
        return jsonify(history=[dict(row) for row in rows])

    @app.get("/api/lab/exams")
    @require_roles("lab")
    def laboratory_exams():
        rows = get_db().execute(
            """
            SELECT e.*, u.name AS patient_name, l.name AS lab_name
            FROM exams e
            JOIN users u ON u.id = e.patient_id
            JOIN labs l ON l.id = e.lab_id
            WHERE e.lab_id = ?
            ORDER BY e.priority DESC, e.expected_completion, e.scheduled_at
            """,
            (g.current_user["lab_id"],),
        ).fetchall()
        return jsonify(
            exams=[laboratory_exam(row) for row in rows],
            can_validate_results=bool(g.current_user["can_validate_results"]),
        )

    @app.patch("/api/lab/exams/<exam_id>")
    @require_roles("lab")
    @csrf_protected
    def update_laboratory_exam(exam_id):
        payload = json_payload()
        if payload is None:
            return api_error("Envie as alterações em formato JSON.", 400)
        connection = get_db()
        exam = connection.execute(
            "SELECT * FROM exams WHERE id = ? AND lab_id = ?",
            (exam_id, g.current_user["lab_id"]),
        ).fetchone()
        if not exam:
            return api_error("Exame não encontrado para esta unidade.", 404)
        if exam["status"] in FINAL_STATUSES:
            return api_error("Exames concluídos não podem ser alterados.", 409)

        status = payload.get("status")
        if status not in LAB_STATUSES:
            return api_error("Status laboratorial inválido.", 400)
        occurrence = str(payload.get("occurrence", "")).strip()
        if len(occurrence) > 500:
            return api_error("A ocorrência deve ter até 500 caracteres.", 400)
        try:
            received_samples = int(payload.get("received_samples", exam["received_samples"]))
        except (TypeError, ValueError):
            return api_error("Quantidade recebida inválida.", 400)
        if not 0 <= received_samples <= exam["expected_samples"]:
            return api_error("A quantidade recebida não pode exceder a esperada.", 400)
        if status in {"NÃO RECEBIDO", "PENDÊNCIA"} and len(occurrence) < 5:
            return api_error("Informe o motivo da ocorrência.", 400)
        if status in {"EM PROCESSAMENTO", "CONCLUÍDO"} and received_samples == 0:
            return api_error("Registre o recebimento da amostra antes de continuar.", 400)
        if status == "CONCLUÍDO" and exam["status"] not in {
            "EM PROCESSAMENTO",
            "PENDÊNCIA",
            "CONCLUÍDO",
        }:
            return api_error("O exame precisa estar em processamento antes de ser concluído.", 409)

        expected_completion = exam["expected_completion"]
        if "expected_completion" in payload:
            completion_value = str(payload["expected_completion"]).strip()
            if completion_value:
                try:
                    completion = datetime.fromisoformat(completion_value)
                except ValueError:
                    return api_error("Previsão de conclusão inválida.", 400)
                expected_completion = timestamp(completion)
            else:
                expected_completion = None

        received_at = exam["received_at"]
        if status == "RECEBIDO" and received_samples == 0:
            return api_error("Informe a quantidade de amostras recebidas.", 400)
        if status == "RECEBIDO" and not received_at:
            received_at = timestamp()

        connection.execute(
            """
            UPDATE exams
            SET status = ?, received_samples = ?, received_at = ?,
                expected_completion = ?, occurrence = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                received_samples,
                received_at,
                expected_completion,
                occurrence or None,
                timestamp(),
                exam_id,
            ),
        )
        add_audit(exam_id, f"Laboratório atualizou o exame para {status}.")
        connection.commit()
        return jsonify(ok=True)

    @app.post("/api/lab/exams/<exam_id>/release")
    @require_roles("lab")
    @csrf_protected
    def release_laboratory_result(exam_id):
        if not g.current_user["can_validate_results"]:
            return api_error("Esta conta não está autorizada a validar resultados.", 403)
        payload = json_payload()
        if payload is None:
            return api_error("Envie a validação em formato JSON.", 400)
        validation_note = str(payload.get("validation_note", "")).strip()
        if len(validation_note) < 8 or len(validation_note) > 500:
            return api_error("Registre uma validação entre 8 e 500 caracteres.", 400)

        connection = get_db()
        exam = connection.execute(
            "SELECT id, status FROM exams WHERE id = ? AND lab_id = ?",
            (exam_id, g.current_user["lab_id"]),
        ).fetchone()
        if not exam:
            return api_error("Exame não encontrado para esta unidade.", 404)
        if exam["status"] != "CONCLUÍDO":
            return api_error("Somente exames concluídos podem ser validados.", 409)

        connection.execute(
            """
            UPDATE exams
            SET status = 'RESULTADO LIBERADO', result_note = ?,
                released_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                "Laudo de demonstração validado. Não contém resultado clínico.",
                timestamp(),
                timestamp(),
                exam_id,
            ),
        )
        add_audit(exam_id, f"Resultado validado: {validation_note}")
        connection.commit()
        return jsonify(ok=True)

    return app


def get_db():
    if "db" not in g:
        connection = sqlite3.connect(current_app_config()["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def current_app_config():
    from flask import current_app

    return current_app.config


def initialize_database(app):
    database = sqlite3.connect(app.config["DATABASE"])
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys = ON")
    database.executescript(
        """
        CREATE TABLE IF NOT EXISTS labs (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            cpf TEXT UNIQUE,
            phone TEXT,
            role TEXT NOT NULL CHECK (role IN ('patient', 'reception', 'lab')),
            password_hash TEXT NOT NULL,
            lab_id TEXT REFERENCES labs(id),
            can_validate_results INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            is_hr INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            password_reset_required INTEGER NOT NULL DEFAULT 0,
            auth_version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS exams (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL UNIQUE,
            patient_id TEXT NOT NULL REFERENCES users(id),
            exam_type TEXT NOT NULL,
            scheduled_at TEXT NOT NULL,
            lab_id TEXT REFERENCES labs(id),
            status TEXT NOT NULL,
            priority INTEGER NOT NULL DEFAULT 0,
            expected_samples INTEGER NOT NULL DEFAULT 1,
            received_samples INTEGER NOT NULL DEFAULT 0,
            collected_at TEXT,
            sent_at TEXT,
            received_at TEXT,
            expected_completion TEXT,
            occurrence TEXT,
            result_note TEXT,
            released_at TEXT,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            exam_id TEXT NOT NULL REFERENCES exams(id),
            actor_id TEXT NOT NULL REFERENCES users(id),
            action TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_resets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT NOT NULL REFERENCES users(id),
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT
        );
        CREATE TABLE IF NOT EXISTS account_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id TEXT NOT NULL REFERENCES users(id),
            target_id TEXT NOT NULL REFERENCES users(id),
            action TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_exams_patient ON exams(patient_id);
        CREATE INDEX IF NOT EXISTS idx_exams_lab ON exams(lab_id);
        CREATE INDEX IF NOT EXISTS idx_exams_status ON exams(status);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_exams_unique_booked_slot
            ON exams(scheduled_at) WHERE status = 'AGENDADO';
        """
    )
    existing_columns = {
        row["name"] for row in database.execute("PRAGMA table_info(users)").fetchall()
    }
    migrations = {
        "is_hr": "INTEGER NOT NULL DEFAULT 0",
        "is_active": "INTEGER NOT NULL DEFAULT 1",
        "password_reset_required": "INTEGER NOT NULL DEFAULT 0",
        "auth_version": "INTEGER NOT NULL DEFAULT 0",
    }
    for column, definition in migrations.items():
        if column not in existing_columns:
            database.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")

    if database.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed_database(app, database)
    else:
        ensure_demo_hr_account(app, database)
    database.commit()
    database.close()


def seed_database(app, database):
    password = app.config.get("DEMO_PASSWORD") or read_or_create_demo_password()
    password_hash = generate_password_hash(password)
    created = now_local()
    labs = [
        ("lab-central", "Laboratório Central"),
        ("lab-parceiro", "Laboratório Parceiro"),
    ]
    database.executemany("INSERT INTO labs (id, name) VALUES (?, ?)", labs)

    users = [
        ("patient-demo", "Ana Paciente (dados fictícios)", DEMO_EMAILS["paciente"], "11111111111", "patient", None, 0),
        ("patient-other", "Bruno Exemplo (dados fictícios)", "paciente2@demo.local", "22222222222", "patient", None, 0),
        ("reception-demo", "Equipe de Recepção", DEMO_EMAILS["recepcao"], None, "reception", None, 0),
        ("hr-demo", "Equipe de Recursos Humanos", DEMO_EMAILS["rh"], None, "reception", None, 0),
        ("lab-central-user", "Equipe Laboratório Central", DEMO_EMAILS["laboratorio central"], None, "lab", "lab-central", 1),
        ("lab-partner-user", "Equipe Laboratório Parceiro", DEMO_EMAILS["laboratorio parceiro"], None, "lab", "lab-parceiro", 0),
    ]
    database.executemany(
        """
        INSERT INTO users (
            id, name, email, cpf, role, lab_id, can_validate_results,
            password_hash, is_hr
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (*user, password_hash, int(user[0] == "hr-demo"))
            for user in users
        ],
    )

    exams = [
        (
            "exam-demo-1",
            "EX-DEMO-001",
            "patient-demo",
            "Hemograma completo",
            timestamp(created + timedelta(days=1, hours=9)),
            "lab-central",
            "EM PROCESSAMENTO",
            0,
            1,
            1,
            timestamp(created),
            timestamp(created),
            timestamp(created),
            timestamp(created + timedelta(days=2)),
            None,
            None,
            None,
            timestamp(created),
        ),
        (
            "exam-demo-2",
            "EX-DEMO-002",
            "patient-demo",
            "Glicemia",
            timestamp(created - timedelta(days=2)),
            "lab-parceiro",
            "RESULTADO LIBERADO",
            0,
            1,
            1,
            timestamp(created - timedelta(days=2)),
            timestamp(created - timedelta(days=2)),
            timestamp(created - timedelta(days=2)),
            timestamp(created - timedelta(days=1)),
            None,
            "Laudo de demonstração validado. Não contém resultado clínico.",
            timestamp(created - timedelta(hours=2)),
            timestamp(created),
        ),
        (
            "exam-demo-3",
            "EX-DEMO-003",
            "patient-other",
            "Urina tipo 1",
            timestamp(created + timedelta(days=1, hours=10)),
            "lab-central",
            "AGUARDANDO ENVIO",
            1,
            1,
            0,
            timestamp(created),
            None,
            None,
            timestamp(created + timedelta(days=2)),
            "Amostra coletada e aguardando transporte.",
            None,
            None,
            timestamp(created),
        ),
    ]
    database.executemany(
        """
        INSERT INTO exams (
            id, code, patient_id, exam_type, scheduled_at, lab_id, status,
            priority, expected_samples, received_samples, collected_at, sent_at,
            received_at, expected_completion, occurrence, result_note, released_at,
            updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        exams,
    )
    for exam_id, actor_id, action in [
        ("exam-demo-1", "reception-demo", "Coleta registrada e amostra encaminhada."),
        ("exam-demo-1", "lab-central-user", "Recebimento confirmado; processamento iniciado."),
        ("exam-demo-2", "lab-partner-user", "Exame concluído e resultado validado."),
        ("exam-demo-3", "reception-demo", "Amostra aguardando envio ao laboratório."),
    ]:
        database.execute(
            "INSERT INTO audit_log (exam_id, actor_id, action, created_at) VALUES (?, ?, ?, ?)",
            (exam_id, actor_id, action, timestamp(created)),
        )


def ensure_demo_hr_account(app, database):
    existing = database.execute(
        "SELECT id, is_hr FROM users WHERE email = ?", (DEMO_EMAILS["rh"],)
    ).fetchone()
    if existing:
        if existing["is_hr"]:
            return
        raise RuntimeError(
            "The demo RH email is already assigned to a non-RH account."
        )
    password = app.config.get("DEMO_PASSWORD") or read_or_create_demo_password()
    database.execute(
        """
        INSERT INTO users (id, name, email, role, password_hash, is_hr)
        VALUES (?, ?, ?, 'reception', ?, 1)
        """,
        (
            str(uuid.uuid4()),
            "Equipe de Recursos Humanos",
            DEMO_EMAILS["rh"],
            generate_password_hash(password),
        ),
    )


def read_or_create_demo_password():
    password_file = INSTANCE / "demo-password.txt"
    if password_file.exists():
        return password_file.read_text(encoding="utf-8").strip()
    password = secrets.token_urlsafe(18)
    password_file.write_text(password, encoding="utf-8")
    return password


def authenticated_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if (
        user is None
        or not user["is_active"]
        or user["auth_version"] != session.get("auth_version")
    ):
        session.clear()
        return None
    return user


def public_user(user):
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": "hr" if user["is_hr"] else user["role"],
        "lab_id": user["lab_id"],
        "lab_name": lab_name(user["lab_id"]),
        "can_validate_results": bool(user["can_validate_results"]),
        "password_reset_required": bool(user["password_reset_required"]),
    }


def lab_name(lab_id):
    if not lab_id:
        return None
    row = get_db().execute("SELECT name FROM labs WHERE id = ?", (lab_id,)).fetchone()
    return row["name"] if row else None


def start_session(user):
    session.clear()
    session["user_id"] = user["id"]
    session["auth_version"] = user["auth_version"]
    session["csrf_token"] = secrets.token_urlsafe(32)


def json_payload():
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else None


def api_error(message, status):
    return jsonify(error=message), status


def csrf_is_valid():
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(expected and supplied and hmac.compare_digest(expected, supplied))


def csrf_protected(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not csrf_is_valid():
            return api_error("Token de segurança inválido. Atualize a página e tente novamente.", 403)
        return view(*args, **kwargs)

    return wrapped


def require_roles(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = authenticated_user()
            if user is None:
                return api_error("Autenticação necessária.", 401)
            effective_role = "hr" if user["is_hr"] else user["role"]
            if effective_role not in roles:
                return api_error("Seu perfil não tem permissão para esta operação.", 403)
            if user["password_reset_required"]:
                return api_error("Troque a senha temporária antes de continuar.", 403)
            g.current_user = user
            return view(*args, **kwargs)

        return wrapped

    return decorator


def add_account_audit(target_id, action):
    get_db().execute(
        """
        INSERT INTO account_audit (actor_id, target_id, action, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (g.current_user["id"], target_id, action[:300], timestamp()),
    )


def mask_email(value):
    name, separator, domain = value.partition("@")
    if not separator:
        return "***"
    return f"{name[:1]}***@{domain}"


def add_audit(exam_id, action):
    get_db().execute(
        """
        INSERT INTO audit_log (exam_id, actor_id, action, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (exam_id, g.current_user["id"], action[:500], timestamp()),
    )


def patient_exam(row):
    result_available = row["status"] == "RESULTADO LIBERADO"
    return {
        "id": row["id"],
        "code": row["code"],
        "exam_type": row["exam_type"],
        "scheduled_at": row["scheduled_at"],
        "lab_name": row["lab_name"],
        "status": row["status"],
        "priority": bool(row["priority"]),
        "occurrence": row["occurrence"],
        "result": row["result_note"] if result_available else None,
        "preparation": EXAM_TYPES.get(row["exam_type"], "Confirme as orientações com a equipe."),
    }


def reception_exam(row):
    status = row["status"]
    expected = row["expected_completion"]
    overdue = bool(
        expected
        and expected < timestamp()
        and status not in FINAL_STATUSES
    )
    return {
        "id": row["id"],
        "code": row["code"],
        "patient_name": row["patient_name"],
        "patient_cpf": mask_cpf(row["patient_cpf"]),
        "exam_type": row["exam_type"],
        "scheduled_at": row["scheduled_at"],
        "lab_id": row["lab_id"],
        "lab_name": row["lab_name"],
        "status": status,
        "priority": bool(row["priority"]),
        "overdue": overdue,
        "expected_samples": row["expected_samples"],
        "received_samples": row["received_samples"],
        "expected_completion": expected,
        "occurrence": row["occurrence"],
    }


def laboratory_exam(row):
    expected = row["expected_completion"]
    overdue = bool(
        expected
        and expected < timestamp()
        and row["status"] not in FINAL_STATUSES
    )
    return {
        "id": row["id"],
        "code": row["code"],
        "patient_name": row["patient_name"],
        "exam_type": row["exam_type"],
        "scheduled_at": row["scheduled_at"],
        "lab_name": row["lab_name"],
        "status": row["status"],
        "priority": bool(row["priority"]),
        "overdue": overdue,
        "expected_samples": row["expected_samples"],
        "received_samples": row["received_samples"],
        "collected_at": row["collected_at"],
        "sent_at": row["sent_at"],
        "received_at": row["received_at"],
        "expected_completion": expected,
        "occurrence": row["occurrence"],
    }


def demo_credentials():
    password = os.environ.get("DEMO_PASSWORD")
    if password:
        return password
    return read_or_create_demo_password()


if __name__ == "__main__":
    application = create_app()
    print("\nContas fictícias do protótipo:")
    for profile, email in DEMO_EMAILS.items():
        print(f"  {profile}: {email}")
    print(f"Senha de demonstração: {demo_credentials()}")
    print("Acesso local: http://127.0.0.1:5000\n")
    application.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
