async function submitForm(formId, endpoint, resultId, formatter) {
  const form = document.getElementById(formId);
  const result = document.getElementById(resultId);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    result.className = "result";
    result.textContent = "กำลังประมวลผล กรุณารอสักครู่...";
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    try {
      const response = await fetch(endpoint, { method: "POST", body: new FormData(form) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "เกิดข้อผิดพลาด");
      result.className = "result success";
      result.innerHTML = formatter(data);
      if (formId === "imageRegisterForm" || formId === "documentRegisterForm") form.reset();
      refreshRegistry();
    } catch (error) {
      result.className = "result error";
      result.textContent = error.message;
    } finally {
      if (button) button.disabled = false;
    }
  });
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#039;"
  }[ch]));
}

submitForm("imageRegisterForm", "/api/register/image", "imageRegisterResult", (d) =>
  `<b>${escapeHtml(d.message)}</b><br>รหัสทะเบียน: <code>${escapeHtml(d.code)}</code><br>SHA-256: <code>${escapeHtml(d.sha256)}</code><br>MSE: ${Number(d.mse).toFixed(6)}<br>PSNR: ${Number(d.psnr_db).toFixed(2)} dB<br><a href="${escapeHtml(d.download_url)}">ดาวน์โหลดภาพ MathGuard PNG</a><br><small>${escapeHtml(d.note)}</small>`
);

submitForm("imageVerifyForm", "/api/verify/image", "imageVerifyResult", (d) =>
  `<b>${escapeHtml(d.result)}</b><br>ข้อมูลในทะเบียน: ${escapeHtml(d.registered.title)}<br>เจ้าของผลงาน: ${escapeHtml(d.registered.owner)}<br>กู้คืนข้อมูลจากภาพ: ${d.embedded_data_recovered ? "สำเร็จ" : "ไม่สำเร็จ"}<br>SHA-256 ตรงกัน: ${d.hash_match ? "ใช่" : "ไม่ใช่"}`
);

submitForm("documentRegisterForm", "/api/register/document", "documentRegisterResult", (d) =>
  `<b>${escapeHtml(d.message)}</b><br>รหัสทะเบียน: <code>${escapeHtml(d.code)}</code><br>SHA-256: <code>${escapeHtml(d.sha256)}</code><br><small>${escapeHtml(d.note)}</small>`
);

submitForm("documentVerifyForm", "/api/verify/document", "documentVerifyResult", (d) =>
  `<b>${escapeHtml(d.result)}</b><br>ประเภท: ${escapeHtml(d.kind)}<br>ชื่อเอกสาร: ${escapeHtml(d.title)}<br>SHA-256 ตรงกัน: ${d.match ? "ใช่" : "ไม่ใช่"}`
);

async function refreshRegistry() {
  const body = document.getElementById("registryBody");
  try {
    const response = await fetch("/api/registry?limit=30");
    const data = await response.json();
    if (!data.records.length) {
      body.innerHTML = '<tr><td colspan="4" class="empty">ยังไม่มีรายการลงทะเบียน</td></tr>';
      return;
    }
    body.innerHTML = data.records.map((r) =>
      `<tr><td><code>${escapeHtml(r.code)}</code></td><td>${escapeHtml(r.kind)}</td><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.issue_date || "—")}</td></tr>`
    ).join("");
  } catch (_) {
    body.innerHTML = '<tr><td colspan="4" class="empty">ไม่สามารถโหลดทะเบียนได้</td></tr>';
  }
}

document.getElementById("refreshRegistry").addEventListener("click", refreshRegistry);
