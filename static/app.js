const state = {
  csrfToken: "",
  user: null,
  labs: [],
  examTypes: []
};

const $ = (selector, root = document) => root.querySelector(selector);
const make = (tag, className, text) => {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
};

async function api(url, options = {}) {
  const headers = { Accept: "application/json", ...(options.headers || {}) };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = state.csrfToken;

  const response = await fetch(url, {
    ...options,
    headers,
    credentials: "same-origin"
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Não foi possível concluir a operação.");
  return data;
}

function setMessage(message, isError = false, target = "#global-status") {
  const element = $(target);
  element.textContent = message;
  element.classList.toggle("is-error", isError);
}

function clearMessage(target = "#global-status") {
  setMessage("", false, target);
}

function formatDate(value) {
  if (!value) return "Não informado";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Não informado";
  return new Intl.DateTimeFormat("pt-BR", {
    dateStyle: "short",
    timeStyle: "short"
  }).format(date);
}

function localDateValue(date = new Date()) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

function addField(parent, labelText, control) {
  const wrapper = make("div", "field");
  const label = make("label", "", labelText);
  label.htmlFor = control.id;
  wrapper.append(label, control);
  parent.append(wrapper);
  return wrapper;
}

function statusBadge(status, priority = false, overdue = false) {
  const group = make("div", "badge-group");
  const statusElement = make("span", `status-badge ${statusClass(status)}`, status);
  group.append(statusElement);
  if (priority) group.append(make("span", "flag-badge flag-priority", "Prioritário"));
  if (overdue) group.append(make("span", "flag-badge flag-overdue", "Atrasado"));
  return group;
}

function statusClass(status) {
  if (status === "RESULTADO LIBERADO" || status === "CONCLUÍDO") return "status-done";
  if (status === "PENDÊNCIA" || status === "NÃO RECEBIDO") return "status-alert";
  if (status === "EM PROCESSAMENTO" || status === "RECEBIDO") return "status-progress";
  return "status-neutral";
}

function showPortal(user) {
  state.user = user;
  $("#login-screen").hidden = true;
  $("#portal").hidden = false;
  $("#welcome-heading").textContent = `Olá, ${user.name}`;
  const roleNames = {
    patient: "Área do paciente",
    reception: "Área da recepção",
    lab: "Área do laboratório",
    hr: "Área de recursos humanos"
  };
  $("#role-label").textContent = roleNames[user.role] || "Área segura";
  $("#account-detail").textContent = user.lab_name || user.email;

  for (const [role, panel] of [
    ["patient", "#patient-panel"],
    ["reception", "#reception-panel"],
    ["lab", "#lab-panel"],
    ["hr", "#hr-panel"]
  ]) {
    $(panel).hidden = user.password_reset_required || user.role !== role;
  }
  $("#change-password-panel").hidden = !user.password_reset_required;

  clearMessage();
  if (user.password_reset_required) return;
  if (user.role === "patient") loadPatient();
  if (user.role === "reception") loadReception();
  if (user.role === "lab") loadLaboratory();
  if (user.role === "hr") loadHrStaff();
}

function showLogin() {
  state.user = null;
  $("#portal").hidden = true;
  $("#login-screen").hidden = false;
}

async function refreshSession() {
  try {
    const data = await api("/api/session");
    state.csrfToken = data.csrf_token;
    if (data.user) showPortal(data.user);
  } catch (error) {
    setMessage(error.message, true, "#login-status");
  }
}

$("#login-tab").addEventListener("click", () => {
  $("#login-form").hidden = false;
  $("#register-form").hidden = true;
  $("#forgot-password-form").hidden = true;
  $("#reset-password-form").hidden = true;
  $("#login-tab").classList.add("is-active");
  $("#register-tab").classList.remove("is-active");
  $("#login-tab").setAttribute("aria-selected", "true");
  $("#register-tab").setAttribute("aria-selected", "false");
  setMessage("", false, "#login-status");
});

$("#register-tab").addEventListener("click", () => {
  $("#login-form").hidden = true;
  $("#register-form").hidden = false;
  $("#forgot-password-form").hidden = true;
  $("#reset-password-form").hidden = true;
  $("#register-tab").classList.add("is-active");
  $("#login-tab").classList.remove("is-active");
  $("#register-tab").setAttribute("aria-selected", "true");
  $("#login-tab").setAttribute("aria-selected", "false");
  setMessage("", false, "#login-status");
});

$("#forgot-password-open").addEventListener("click", () => {
  $("#login-form").hidden = true;
  $("#register-form").hidden = true;
  $("#forgot-password-form").hidden = false;
  $("#reset-password-form").hidden = true;
  setMessage("", false, "#login-status");
});

$("#forgot-password-back").addEventListener("click", () => $("#login-tab").click());
$("#reset-password-back").addEventListener("click", () => $("#login-tab").click());

$("#forgot-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  setMessage("Solicitando instruções...", false, "#login-status");
  try {
    const data = await api("/api/password-reset/request", {
      method: "POST",
      body: JSON.stringify({ email: form.get("email") })
    });
    $("#forgot-password-form").hidden = true;
    $("#reset-password-form").hidden = false;
    $("#reset-password-token").focus();
    setMessage(data.message, false, "#login-status");
  } catch (error) {
    setMessage(error.message, true, "#login-status");
  }
});

$("#reset-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  setMessage("Redefinindo senha...", false, "#login-status");
  try {
    const data = await api("/api/password-reset/complete", {
      method: "POST",
      body: JSON.stringify({
        token: form.get("token"),
        password: form.get("password")
      })
    });
    state.csrfToken = data.csrf_token;
    formElement.reset();
    $("#login-tab").click();
    setMessage(data.message, false, "#login-status");
  } catch (error) {
    setMessage(error.message, true, "#login-status");
  }
});

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage("Verificando acesso...", false, "#login-status");
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({
        email: form.get("email"),
        password: form.get("password")
      })
    });
    state.csrfToken = data.csrf_token;
    formElement.reset();
    showPortal(data.user);
  } catch (error) {
    setMessage(error.message, true, "#login-status");
  }
});

$("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMessage("Criando a conta...", false, "#login-status");
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  try {
    const data = await api("/api/register", {
      method: "POST",
      body: JSON.stringify({
        name: form.get("name"),
        cpf: form.get("cpf"),
        phone: form.get("phone"),
        email: form.get("email"),
        password: form.get("password")
      })
    });
    state.csrfToken = data.csrf_token;
    formElement.reset();
    showPortal(data.user);
  } catch (error) {
    setMessage(error.message, true, "#login-status");
  }
});

$("#change-password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  setMessage("Salvando a nova senha...");
  try {
    const data = await api("/api/account/change-password", {
      method: "POST",
      body: JSON.stringify({
        current_password: form.get("current_password"),
        new_password: form.get("new_password")
      })
    });
    state.csrfToken = data.csrf_token;
    formElement.reset();
    showPortal(data.user);
    setMessage("Senha atualizada com sucesso.");
  } catch (error) {
    setMessage(error.message, true);
  }
});

$("#logout-button").addEventListener("click", async () => {
  try {
    const data = await api("/api/logout", { method: "POST", body: "{}" });
    state.csrfToken = data.csrf_token;
    showLogin();
    $("#login-tab").click();
  } catch (error) {
    setMessage(error.message, true);
  }
});

function renderPatientExams(exams) {
  const container = $("#patient-exams");
  container.replaceChildren();
  if (!exams.length) {
    container.append(make("p", "empty-state", "Você ainda não tem exames cadastrados."));
    return;
  }

  exams.forEach((exam) => {
    const card = make("article", "exam-card");
    const header = make("div", "exam-card-header");
    const identity = make("div");
    identity.append(make("span", "exam-code", exam.code), make("h3", "", exam.exam_type));
    header.append(identity, statusBadge(exam.status, exam.priority));
    const details = make("dl", "detail-grid");
    addDetail(details, "Agendamento", formatDate(exam.scheduled_at));
    addDetail(details, "Laboratório", exam.lab_name || "A definir pela recepção");
    addDetail(details, "Orientação", exam.preparation);
    card.append(header, details);
    if (exam.occurrence) card.append(make("p", "occurrence-note", exam.occurrence));
    if (exam.result) card.append(make("p", "result-note", exam.result));
    container.append(card);
  });
}

function addDetail(list, label, value) {
  const group = make("div");
  group.append(make("dt", "", label), make("dd", "", value || "Não informado"));
  list.append(group);
}

async function loadPatient() {
  try {
    const [examData, typesData] = await Promise.all([
      api("/api/patient/exams"),
      api("/api/patient/exam-types")
    ]);
    renderPatientExams(examData.exams);
    state.examTypes = typesData.exam_types;
    const select = $("#appointment-type");
    select.replaceChildren();
    state.examTypes.forEach((item) => {
      const option = make("option", "", item.name);
      option.value = item.name;
      select.append(option);
    });
    updatePreparation();
    const dateInput = $("#appointment-date");
    dateInput.min = localDateValue(new Date(Date.now() + 86400000));
    dateInput.max = localDateValue(new Date(Date.now() + 30 * 86400000));
  } catch (error) {
    setMessage(error.message, true);
  }
}

function updatePreparation() {
  const selected = state.examTypes.find((item) => item.name === $("#appointment-type").value);
  $("#preparation-help").textContent = selected ? selected.preparation : "";
}

$("#appointment-type").addEventListener("change", updatePreparation);
$("#appointment-date").addEventListener("change", async (event) => {
  const timeSelect = $("#appointment-time");
  timeSelect.replaceChildren();
  try {
    const data = await api(`/api/patient/slots?date=${encodeURIComponent(event.currentTarget.value)}`);
    if (!data.slots.length) {
      timeSelect.append(new Option("Nenhum horário disponível", ""));
      return;
    }
    timeSelect.append(new Option("Selecione um horário", ""));
    data.slots.forEach((slot) => timeSelect.append(new Option(slot, slot)));
  } catch (error) {
    timeSelect.append(new Option("Não foi possível carregar os horários", ""));
    setMessage(error.message, true);
  }
});

$("#appointment-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  try {
    await api("/api/patient/appointments", {
      method: "POST",
      body: JSON.stringify({
        exam_type: form.get("exam_type"),
        date: form.get("date"),
        time: form.get("time")
      })
    });
    formElement.reset();
    $("#appointment-time").replaceChildren(new Option("Selecione uma data primeiro", ""));
    updatePreparation();
    setMessage("Solicitação de agendamento registrada.");
    await loadPatient();
  } catch (error) {
    setMessage(error.message, true);
  }
});

$("#refresh-patient").addEventListener("click", loadPatient);

function renderReceptionExams(exams) {
  const container = $("#reception-exams");
  container.replaceChildren();
  if (!exams.length) {
    container.append(make("p", "empty-state", "Nenhum exame encontrado para esta busca."));
    return;
  }
  exams.forEach((exam) => container.append(receptionCard(exam)));
}

function receptionCard(exam) {
  const card = make("article", "exam-card staff-card");
  const header = make("div", "exam-card-header");
  const identity = make("div");
  identity.append(
    make("span", "exam-code", `${exam.code} · ${exam.patient_cpf}`),
    make("h3", "", exam.patient_name),
    make("p", "card-subtitle", exam.exam_type)
  );
  header.append(identity, statusBadge(exam.status, exam.priority, exam.overdue));
  const details = make("dl", "detail-grid");
  addDetail(details, "Agendamento", formatDate(exam.scheduled_at));
  addDetail(details, "Laboratório", exam.lab_name || "Ainda não atribuído");
  addDetail(details, "Amostras", `${exam.received_samples}/${exam.expected_samples} recebidas`);
  addDetail(details, "Prazo", formatDate(exam.expected_completion));

  const actions = make("div", "staff-actions");
  const status = make("select", "control");
  status.setAttribute("aria-label", `Status de ${exam.code}`);
  const isFinal = ["CONCLUÍDO", "RESULTADO LIBERADO"].includes(exam.status);
  if (isFinal) status.append(new Option(exam.status, exam.status));
  [
    "AGENDADO",
    "AGUARDANDO COLETA",
    "COLETADO",
    "AGUARDANDO ENVIO",
    "EM TRANSPORTE",
    "PENDÊNCIA"
  ].forEach((value) => status.append(new Option(value, value)));
  status.value = exam.status;

  const lab = make("select", "control");
  lab.setAttribute("aria-label", `Laboratório de ${exam.code}`);
  lab.append(new Option("Sem laboratório", ""));
  state.labs.forEach((item) => lab.append(new Option(item.name, item.id)));
  lab.value = exam.lab_id || "";

  const schedule = make("input", "control");
  schedule.type = "datetime-local";
  schedule.value = exam.scheduled_at || "";
  schedule.setAttribute("aria-label", `Agendamento de ${exam.code}`);

  const occurrence = make("textarea", "control");
  occurrence.rows = 2;
  occurrence.maxLength = 500;
  occurrence.placeholder = "Observação ou justificativa";
  occurrence.value = exam.occurrence || "";
  occurrence.setAttribute("aria-label", `Observação de ${exam.code}`);

  const save = make("button", "button button-primary", "Salvar atualização");
  save.type = "button";
  if (isFinal) {
    status.disabled = true;
    lab.disabled = true;
    schedule.disabled = true;
    occurrence.disabled = true;
    save.disabled = true;
  }
  save.addEventListener("click", async () => {
    try {
      await api(`/api/reception/exams/${encodeURIComponent(exam.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: status.value,
          lab_id: lab.value || null,
          scheduled_at: schedule.value,
          occurrence: occurrence.value
        })
      });
      setMessage(`Exame ${exam.code} atualizado.`);
      await loadReception();
    } catch (error) {
      setMessage(error.message, true);
    }
  });

  const history = make("button", "button button-outline", "Ver histórico");
  history.type = "button";
  history.addEventListener("click", () => showHistory(exam.id));
  actions.append(status, lab, schedule, occurrence, save, history);
  card.append(header, details, actions);
  return card;
}

async function loadReception() {
  try {
    const parameters = new URLSearchParams({
      search: $("#reception-search").value.trim(),
      status: $("#reception-status").value,
      lab_id: $("#reception-lab").value,
      date: $("#reception-date").value,
      priority: $("#reception-priority").value
    });
    const [examData, labData] = await Promise.all([
      api(`/api/reception/exams?${parameters.toString()}`),
      api("/api/reception/labs")
    ]);
    state.labs = labData.labs;
    const labSelect = $("#reception-lab");
    const selectedLab = labSelect.value;
    if (labSelect.options.length === 1) {
      state.labs.forEach((item) => labSelect.append(new Option(item.name, item.id)));
    }
    if ([...labSelect.options].some((option) => option.value === selectedLab)) {
      labSelect.value = selectedLab;
    }
    renderReceptionExams(examData.exams);
  } catch (error) {
    setMessage(error.message, true);
  }
}

$("#reception-filter").addEventListener("submit", (event) => {
  event.preventDefault();
  loadReception();
});

async function showHistory(examId) {
  try {
    const data = await api(`/api/reception/exams/${encodeURIComponent(examId)}/history`);
    const list = $("#history-list");
    list.replaceChildren();
    if (!data.history.length) list.append(make("li", "empty-state", "Nenhuma alteração registrada."));
    data.history.forEach((entry) => {
      const item = make("li", "history-entry");
      item.append(
        make("strong", "", entry.action),
        make("span", "", `${entry.actor_name} · ${formatDate(entry.created_at)}`)
      );
      list.append(item);
    });
    $("#history-dialog").showModal();
  } catch (error) {
    setMessage(error.message, true);
  }
}

$("#close-history").addEventListener("click", () => $("#history-dialog").close());

function laboratoryCard(exam, canValidate) {
  const card = make("article", "exam-card staff-card");
  const header = make("div", "exam-card-header");
  const identity = make("div");
  identity.append(
    make("span", "exam-code", exam.code),
    make("h3", "", exam.patient_name),
    make("p", "card-subtitle", exam.exam_type)
  );
  header.append(identity, statusBadge(exam.status, exam.priority, exam.overdue));

  const details = make("dl", "detail-grid");
  addDetail(details, "Coleta", formatDate(exam.collected_at));
  addDetail(details, "Recebimento", formatDate(exam.received_at));
  addDetail(details, "Amostras", `${exam.received_samples}/${exam.expected_samples} recebidas`);
  addDetail(details, "Prazo previsto", formatDate(exam.expected_completion));

  const actions = make("div", "staff-actions");
  const status = make("select", "control");
  status.setAttribute("aria-label", `Status laboratorial de ${exam.code}`);
  status.append(new Option("Selecione uma atualização", ""));
  ["RECEBIDO", "NÃO RECEBIDO", "EM PROCESSAMENTO", "PENDÊNCIA", "CONCLUÍDO"]
    .forEach((value) => status.append(new Option(value, value)));
  if (LAB_STATUSES_FOR_FORM.includes(exam.status)) status.value = exam.status;

  const received = make("input", "control");
  received.type = "number";
  received.min = "0";
  received.max = String(exam.expected_samples);
  received.value = String(exam.received_samples);
  received.setAttribute("aria-label", `Quantidade recebida de ${exam.code}`);

  const completion = make("input", "control");
  completion.type = "datetime-local";
  completion.value = exam.expected_completion || "";
  completion.setAttribute("aria-label", `Previsão de conclusão de ${exam.code}`);

  const occurrence = make("textarea", "control");
  occurrence.rows = 2;
  occurrence.maxLength = 500;
  occurrence.placeholder = "Motivo de pendência ou observação";
  occurrence.value = exam.occurrence || "";
  occurrence.setAttribute("aria-label", `Ocorrência de ${exam.code}`);

  const save = make("button", "button button-primary", "Atualizar processamento");
  save.type = "button";
  const isFinal = ["CONCLUÍDO", "RESULTADO LIBERADO"].includes(exam.status);
  save.disabled = isFinal || !status.value;
  status.addEventListener("change", () => {
    save.disabled = isFinal || !status.value;
  });
  save.addEventListener("click", async () => {
    try {
      await api(`/api/lab/exams/${encodeURIComponent(exam.id)}`, {
        method: "PATCH",
        body: JSON.stringify({
          status: status.value,
          received_samples: Number(received.value),
          expected_completion: completion.value,
          occurrence: occurrence.value
        })
      });
      setMessage(`Exame ${exam.code} atualizado.`);
      await loadLaboratory();
    } catch (error) {
      setMessage(error.message, true);
    }
  });
  if (isFinal) {
    status.disabled = true;
    received.disabled = true;
    completion.disabled = true;
    occurrence.disabled = true;
  }
  actions.append(status, received, completion, occurrence, save);

  if (canValidate) {
    const validationNote = make("input", "control");
    validationNote.maxLength = 500;
    validationNote.placeholder = "Nota de validação profissional";
    validationNote.setAttribute("aria-label", `Nota de validação de ${exam.code}`);
    const release = make("button", "button button-outline", "Validar e liberar resultado");
    release.type = "button";
    release.disabled = exam.status !== "CONCLUÍDO";
    release.addEventListener("click", async () => {
      try {
        await api(`/api/lab/exams/${encodeURIComponent(exam.id)}/release`, {
          method: "POST",
          body: JSON.stringify({ validation_note: validationNote.value })
        });
        setMessage(`Resultado de ${exam.code} validado e liberado.`);
        await loadLaboratory();
      } catch (error) {
        setMessage(error.message, true);
      }
    });
    actions.append(validationNote, release);
  }

  card.append(header, details, actions);
  if (exam.occurrence) card.append(make("p", "occurrence-note", exam.occurrence));
  return card;
}

const LAB_STATUSES_FOR_FORM = [
  "RECEBIDO",
  "NÃO RECEBIDO",
  "EM PROCESSAMENTO",
  "PENDÊNCIA",
  "CONCLUÍDO"
];

async function loadLaboratory() {
  try {
    const data = await api("/api/lab/exams");
    $("#lab-unit").textContent = state.user.lab_name || "Unidade atribuída";
    const container = $("#lab-exams");
    container.replaceChildren();
    if (!data.exams.length) {
      container.append(make("p", "empty-state", "Não há exames encaminhados para esta unidade."));
      return;
    }
    data.exams.forEach((exam) => {
      container.append(laboratoryCard(exam, data.can_validate_results));
    });
  } catch (error) {
    setMessage(error.message, true);
  }
}

$("#refresh-lab").addEventListener("click", loadLaboratory);

function staffCard(staff) {
  const card = make("article", "exam-card staff-card");
  const heading = make("div", "exam-card-header");
  const details = make("div", "exam-main");
  const roleName = staff.role === "lab" ? "Laboratório" : "Recepção";
  details.append(
    make("p", "eyebrow", roleName),
    make("h3", "", staff.name),
    make("p", "staff-email", staff.email)
  );
  const activeText = staff.is_active ? "Acesso ativo" : "Acesso removido";
  heading.append(details, make("span", staff.is_active ? "status-badge status-done" : "status-badge status-alert", activeText));
  card.append(heading);

  const metadata = make("p", "helper-text");
  const assignments = [];
  if (staff.lab_name) assignments.push(`Unidade: ${staff.lab_name}`);
  if (staff.can_validate_results) assignments.push("Pode validar resultados");
  if (staff.password_reset_required) assignments.push("Troca de senha pendente");
  metadata.textContent = assignments.join(" · ") || "Sem permissões adicionais";
  card.append(metadata);

  const actions = make("div", "staff-actions");
  const temporaryPassword = make("input", "control");
  temporaryPassword.type = "password";
  temporaryPassword.minLength = 12;
  temporaryPassword.autocomplete = "new-password";
  temporaryPassword.placeholder = "Nova senha temporária";
  temporaryPassword.setAttribute("aria-label", `Senha temporária de ${staff.name}`);
  temporaryPassword.disabled = !staff.is_active;
  const resetButton = make("button", "button button-outline", "Redefinir senha");
  resetButton.type = "button";
  resetButton.disabled = !staff.is_active;
  resetButton.addEventListener("click", async () => {
    if (temporaryPassword.value.length < 12) {
      setMessage("A senha temporária deve ter pelo menos 12 caracteres.", true);
      return;
    }
    try {
      const data = await api(`/api/hr/staff/${encodeURIComponent(staff.id)}/temporary-password`, {
        method: "POST",
        body: JSON.stringify({ temporary_password: temporaryPassword.value })
      });
      temporaryPassword.value = "";
      setMessage(data.message);
      loadHrStaff();
    } catch (error) {
      setMessage(error.message, true);
    }
  });

  const activeButton = make(
    "button",
    staff.is_active ? "button button-outline" : "button button-primary",
    staff.is_active ? "Remover acesso" : "Reativar acesso"
  );
  activeButton.type = "button";
  activeButton.addEventListener("click", async () => {
    try {
      await api(`/api/hr/staff/${encodeURIComponent(staff.id)}/active`, {
        method: "PATCH",
        body: JSON.stringify({ active: !staff.is_active })
      });
      setMessage(staff.is_active ? "Acesso removido." : "Acesso reativado.");
      loadHrStaff();
    } catch (error) {
      setMessage(error.message, true);
    }
  });
  actions.append(temporaryPassword, resetButton, activeButton);
  card.append(actions);
  return card;
}

async function loadHrStaff() {
  try {
    const data = await api("/api/hr/staff");
    state.labs = data.labs;
    const labSelect = $("#staff-lab");
    const selectedLab = labSelect.value;
    labSelect.replaceChildren(...state.labs.map((lab) => new Option(lab.name, lab.id)));
    if (state.labs.some((lab) => lab.id === selectedLab)) labSelect.value = selectedLab;
    const container = $("#staff-list");
    container.replaceChildren();
    if (!data.staff.length) {
      container.append(make("p", "empty-state", "Ainda não há contas de funcionários."));
      return;
    }
    data.staff.forEach((staff) => container.append(staffCard(staff)));
  } catch (error) {
    setMessage(error.message, true);
  }
}

$("#staff-role").addEventListener("change", (event) => {
  const isLab = event.currentTarget.value === "lab";
  $("#staff-lab-field").hidden = !isLab;
  $("#staff-lab").required = isLab;
});

$("#staff-create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  setMessage("Criando acesso...");
  try {
    const data = await api("/api/hr/staff", {
      method: "POST",
      body: JSON.stringify({
        name: form.get("name"),
        email: form.get("email"),
        role: form.get("role"),
        lab_id: form.get("lab_id"),
        temporary_password: form.get("temporary_password")
      })
    });
    formElement.reset();
    $("#staff-role").dispatchEvent(new Event("change"));
    setMessage(data.message);
    await loadHrStaff();
  } catch (error) {
    setMessage(error.message, true);
  }
});

$("#refresh-staff").addEventListener("click", loadHrStaff);

document.querySelectorAll('input[name="cpf"]').forEach((input) => {
  input.addEventListener("input", () => {
    const digits = input.value.replace(/\D/g, "").slice(0, 11);
    input.value = digits
      .replace(/(\d{3})(\d)/, "$1.$2")
      .replace(/(\d{3})(\d)/, "$1.$2")
      .replace(/(\d{3})(\d{1,2})$/, "$1-$2");
  });
});

refreshSession();
