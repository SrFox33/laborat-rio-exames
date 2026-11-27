import contextlib
import io
import re
import tempfile
import unittest
from pathlib import Path
from datetime import date, timedelta

from app import create_app


DEMO_PASSWORD = "LocalTestOnly123!"


class PermissionTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        database_path = Path(self.temporary_directory.name) / "tests.sqlite3"
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(database_path),
                "SECRET_KEY": "test-key-not-for-production",
                "DEMO_PASSWORD": DEMO_PASSWORD,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temporary_directory.cleanup()

    def login(self, email):
        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        response = self.client.post(
            "/api/login",
            json={"email": email, "password": DEMO_PASSWORD},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200)
        return response.get_json()["csrf_token"]

    def test_patient_cannot_access_reception_or_laboratory_routes(self):
        self.login("paciente@demo.local")

        reception = self.client.get("/api/reception/exams")
        laboratory = self.client.get("/api/lab/exams")
        human_resources = self.client.get("/api/hr/staff")

        self.assertEqual(reception.status_code, 403)
        self.assertEqual(laboratory.status_code, 403)
        self.assertEqual(human_resources.status_code, 403)

    def test_patient_only_receives_own_exams_and_released_results(self):
        self.login("paciente@demo.local")

        response = self.client.get("/api/patient/exams")

        self.assertEqual(response.status_code, 200)
        exams = response.get_json()["exams"]
        self.assertEqual({exam["code"] for exam in exams}, {"EX-DEMO-001", "EX-DEMO-002"})
        self.assertNotIn("patient_cpf", exams[0])
        released = next(exam for exam in exams if exam["status"] == "RESULTADO LIBERADO")
        processing = next(exam for exam in exams if exam["status"] == "EM PROCESSAMENTO")
        self.assertIsNotNone(released["result"])
        self.assertIsNone(processing["result"])

    def test_laboratory_only_sees_and_updates_its_assigned_exams(self):
        csrf = self.login("laboratorio.parceiro@demo.local")

        response = self.client.get("/api/lab/exams")
        exams = response.get_json()["exams"]
        self.assertEqual({exam["code"] for exam in exams}, {"EX-DEMO-002"})
        self.assertNotIn("patient_cpf", exams[0])

        update = self.client.patch(
            "/api/lab/exams/exam-demo-1",
            json={"status": "CONCLUÍDO", "received_samples": 1},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(update.status_code, 404)

    def test_missing_csrf_token_rejects_patient_changes(self):
        self.login("paciente@demo.local")

        response = self.client.post(
            "/api/patient/appointments",
            json={
                "exam_type": "Hemograma completo",
                "date": "2030-01-02",
                "time": "09:00",
            },
        )

        self.assertEqual(response.status_code, 403)

    def test_registration_creates_patient_role_only(self):
        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        response = self.client.post(
            "/api/register",
            json={
                "name": "Pessoa de Demonstração",
                "email": "novo.paciente@example.test",
                "cpf": "52998224725",
                "phone": "+5500000000000",
                "password": "StrongPass123!",
            },
            headers={"X-CSRF-Token": csrf},
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["user"]["role"], "patient")

    def test_patient_can_book_only_an_available_future_slot(self):
        csrf = self.login("paciente@demo.local")
        selected_day = date.today() + timedelta(days=1)
        while selected_day.weekday() >= 5:
            selected_day += timedelta(days=1)

        slots = self.client.get(f"/api/patient/slots?date={selected_day.isoformat()}")
        self.assertEqual(slots.status_code, 200)
        available_time = slots.get_json()["slots"][0]
        response = self.client.post(
            "/api/patient/appointments",
            json={
                "exam_type": "Hemograma completo",
                "date": selected_day.isoformat(),
                "time": available_time,
            },
            headers={"X-CSRF-Token": csrf},
        )

        self.assertEqual(response.status_code, 201)
        exam = response.get_json()["exam"]
        self.assertEqual(exam["status"], "AGENDADO")
        self.assertIsNone(exam["lab_name"])

    def test_authorized_lab_can_complete_and_release_result(self):
        csrf = self.login("laboratorio.central@demo.local")
        complete = self.client.patch(
            "/api/lab/exams/exam-demo-1",
            json={"status": "CONCLUÍDO", "received_samples": 1},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(complete.status_code, 200)

        release = self.client.post(
            "/api/lab/exams/exam-demo-1/release",
            json={"validation_note": "Conferido pelo profissional responsável."},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(release.status_code, 200)
        locked = self.client.patch(
            "/api/lab/exams/exam-demo-1",
            json={"status": "EM PROCESSAMENTO", "received_samples": 1},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(locked.status_code, 409)

        self.client.post(
            "/api/logout",
            json={},
            headers={"X-CSRF-Token": csrf},
        )
        self.login("paciente@demo.local")
        exams = self.client.get("/api/patient/exams").get_json()["exams"]
        released = next(exam for exam in exams if exam["code"] == "EX-DEMO-001")
        self.assertEqual(released["status"], "RESULTADO LIBERADO")
        self.assertIn("demonstração", released["result"])

    def test_reception_records_sample_dispatch(self):
        csrf = self.login("recepcao@demo.local")
        response = self.client.patch(
            "/api/reception/exams/exam-demo-3",
            json={
                "status": "EM TRANSPORTE",
                "lab_id": "lab-central",
                "scheduled_at": "2030-01-02T09:00",
                "occurrence": "Amostra enviada ao laboratório.",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(response.status_code, 200)

        self.client.post("/api/logout", json={}, headers={"X-CSRF-Token": csrf})
        self.login("laboratorio.central@demo.local")
        exams = self.client.get("/api/lab/exams").get_json()["exams"]
        dispatched = next(exam for exam in exams if exam["code"] == "EX-DEMO-003")
        self.assertIsNotNone(dispatched["sent_at"])
        self.assertEqual(dispatched["status"], "EM TRANSPORTE")

    def test_reception_filters_priority_and_assigned_laboratory(self):
        self.login("recepcao@demo.local")

        priority = self.client.get("/api/reception/exams?priority=1")
        partner = self.client.get("/api/reception/exams?lab_id=lab-parceiro")

        self.assertEqual(
            {exam["code"] for exam in priority.get_json()["exams"]},
            {"EX-DEMO-003"},
        )
        self.assertEqual(
            {exam["code"] for exam in partner.get_json()["exams"]},
            {"EX-DEMO-002"},
        )

    def test_non_validator_laboratory_account_cannot_release_result(self):
        csrf = self.login("laboratorio.parceiro@demo.local")

        response = self.client.post(
            "/api/lab/exams/exam-demo-2/release",
            json={"validation_note": "Validação de demonstração"},
            headers={"X-CSRF-Token": csrf},
        )

        self.assertEqual(response.status_code, 403)

    def test_hr_manages_staff_without_access_to_clinical_systems(self):
        csrf = self.login("rh@demo.local")
        for endpoint in (
            "/api/patient/exams",
            "/api/reception/exams",
            "/api/lab/exams",
        ):
            self.assertEqual(self.client.get(endpoint).status_code, 403)

        listing = self.client.get("/api/hr/staff")
        self.assertEqual(listing.status_code, 200)
        self.assertNotIn(
            "paciente@demo.local",
            {staff["email"] for staff in listing.get_json()["staff"]},
        )
        created = self.client.post(
            "/api/hr/staff",
            json={
                "name": "Funcionário de laboratório",
                "email": "novo.funcionario@example.test",
                "role": "lab",
                "lab_id": "lab-central",
                "temporary_password": "TempPassForLab123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(created.status_code, 201)
        staff_id = next(
            item["id"]
            for item in self.client.get("/api/hr/staff").get_json()["staff"]
            if item["email"] == "novo.funcionario@example.test"
        )
        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        login = self.client.post(
            "/api/login",
            json={
                "email": "novo.funcionario@example.test",
                "password": "TempPassForLab123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(login.status_code, 200)
        csrf = login.get_json()["csrf_token"]
        session = self.client.get("/api/session").get_json()
        self.assertTrue(session["user"]["password_reset_required"])
        self.assertEqual(self.client.get("/api/lab/exams").status_code, 403)
        changed = self.client.post(
            "/api/account/change-password",
            json={
                "current_password": "TempPassForLab123!",
                "new_password": "EmployeeNewPassword123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(changed.status_code, 200)
        self.assertFalse(changed.get_json()["user"]["password_reset_required"])
        self.assertEqual(self.client.get("/api/lab/exams").status_code, 200)
        self.assertNotEqual(staff_id, "")

    def test_hr_can_deactivate_employee_access(self):
        csrf = self.login("rh@demo.local")
        created = self.client.post(
            "/api/hr/staff",
            json={
                "name": "Recepcionista de teste",
                "email": "recepcionista.teste@example.test",
                "role": "reception",
                "temporary_password": "TempReceptionPass123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(created.status_code, 201)
        staff = next(
            item
            for item in self.client.get("/api/hr/staff").get_json()["staff"]
            if item["email"] == "recepcionista.teste@example.test"
        )
        deactivated = self.client.patch(
            f"/api/hr/staff/{staff['id']}/active",
            json={"active": False},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(deactivated.status_code, 200)

        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        login = self.client.post(
            "/api/login",
            json={
                "email": "recepcionista.teste@example.test",
                "password": "TempReceptionPass123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(login.status_code, 401)

    def test_hr_password_reset_invalidates_sessions_and_requires_password_change(self):
        csrf = self.login("rh@demo.local")
        created = self.client.post(
            "/api/hr/staff",
            json={
                "name": "Funcionário com senha esquecida",
                "email": "senha.esquecida@example.test",
                "role": "reception",
                "temporary_password": "InitialTempPassword123!",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(created.status_code, 201)
        staff = next(
            item
            for item in self.client.get("/api/hr/staff").get_json()["staff"]
            if item["email"] == "senha.esquecida@example.test"
        )

        employee_client = self.app.test_client()
        employee_csrf = employee_client.get("/api/session").get_json()["csrf_token"]
        employee_login = employee_client.post(
            "/api/login",
            json={
                "email": "senha.esquecida@example.test",
                "password": "InitialTempPassword123!",
            },
            headers={"X-CSRF-Token": employee_csrf},
        )
        self.assertEqual(employee_login.status_code, 200)

        reset = self.client.post(
            f"/api/hr/staff/{staff['id']}/temporary-password",
            json={"temporary_password": "ReplacementTempPassword123!"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(employee_client.get("/api/reception/exams").status_code, 401)

        employee_csrf = employee_client.get("/api/session").get_json()["csrf_token"]
        employee_login = employee_client.post(
            "/api/login",
            json={
                "email": "senha.esquecida@example.test",
                "password": "ReplacementTempPassword123!",
            },
            headers={"X-CSRF-Token": employee_csrf},
        )
        self.assertEqual(employee_login.status_code, 200)
        self.assertTrue(employee_login.get_json()["user"]["password_reset_required"])

    def test_patient_password_recovery_token_is_one_time_and_not_returned(self):
        csrf = self.client.get("/api/session").get_json()["csrf_token"]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            requested = self.client.post(
                "/api/password-reset/request",
                json={"email": "paciente@demo.local"},
                headers={"X-CSRF-Token": csrf},
            )
        self.assertEqual(requested.status_code, 200)
        self.assertNotIn("token", requested.get_json())
        token = re.search(r"token: ([A-Za-z0-9_-]+)", output.getvalue()).group(1)

        reset = self.client.post(
            "/api/password-reset/complete",
            json={"token": token, "password": "PatientNewPassword123!"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(reset.status_code, 200)
        csrf = reset.get_json()["csrf_token"]
        reused = self.client.post(
            "/api/password-reset/complete",
            json={"token": token, "password": "PatientAnotherPassword123!"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(reused.status_code, 400)

        login_csrf = self.client.get("/api/session").get_json()["csrf_token"]
        old_password = self.client.post(
            "/api/login",
            json={"email": "paciente@demo.local", "password": DEMO_PASSWORD},
            headers={"X-CSRF-Token": login_csrf},
        )
        self.assertEqual(old_password.status_code, 401)
        login_csrf = self.client.get("/api/session").get_json()["csrf_token"]
        new_password = self.client.post(
            "/api/login",
            json={
                "email": "paciente@demo.local",
                "password": "PatientNewPassword123!",
            },
            headers={"X-CSRF-Token": login_csrf},
        )
        self.assertEqual(new_password.status_code, 200)


if __name__ == "__main__":
    unittest.main()
