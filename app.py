import gradio as gr
import numpy as np
import math
import os
from PIL import Image

K = np.array([[3, 3], [2, 5]], dtype=int)
INV_K = np.array([[29, 85], [142, 171]], dtype=int)

def read_watermark_data(image):
    flat = np.array(image.convert("RGB"), dtype=np.uint8).flatten()
    if len(flat) < 32: return None, False, None, None
    hdr_bits = [str(flat[i] & 1) for i in range(32)]
    hdr = [int(''.join(hdr_bits[i:i+8]), 2) for i in range(0, 32, 8)]
    if hdr[0] != 170 or hdr[1] != 85: return None, False, None, None
    total_bits = (4 + hdr[2]) * 8
    repeats = 5
    if total_bits * repeats > len(flat) or hdr[2] == 0: return None, False, None, None
    voted_bits = ['1' if sum([flat[r * total_bits + b] & 1 for r in range(repeats)]) >= 3 else '0' for b in range(total_bits)]
    sel_bytes = [int(''.join(voted_bits[i:i+8]), 2) for i in range(32, total_bits, 8)]
    is_valid_checksum = (sum(sel_bytes) % 256) == hdr[3]
    C = np.array(sel_bytes, dtype=int).reshape(-1, 2).T
    P = np.dot(INV_K, C) % 256
    dec = bytes([int(x) for x in P.T.flatten() if x != 0]).decode('utf-8', errors='replace')
    return dec, is_valid_checksum, C, P

def hide_watermark(image, doc_type, owner_name, doc_id):
    if image is None or not owner_name:
        return None, "⚠️ กรุณาแนบไฟล์เอกสาร/ภาพผลงาน และระบุชื่อเจ้าของสิทธิ์ก่อนครับ", gr.update(visible=False, value="")

    # ตรวจสอบก่อนฝัง (Pre-Scan Detection) ป้องกันการแอบอ้างซ้ำซ้อน
    existing_data, _, _, _ = read_watermark_data(image)
    if existing_data is not None:
        alert_msg = f"⛔ ปฏิเสธการฝังข้อมูล! เอกสาร/ภาพนี้มีลายน้ำรับรองอยู่แล้ว\n🛡️ ข้อมูลเจ้าของสิทธิ์ตัวจริง:\n{existing_data}"
        return None, alert_msg, gr.update(visible=False, value="")

    full_text = f"[{doc_type}] เจ้าของสิทธิ์: {owner_name}" + (f" | เลขที่/รหัสอ้างอิง: {doc_id}" if doc_id else "")

    orig_img = image.convert("RGB")
    orig_arr = np.array(orig_img, dtype=np.uint8)
    flat = orig_arr.flatten().copy()

    b_data = list(full_text.encode('utf-8')) + ([0] if len(full_text.encode('utf-8')) % 2 != 0 else [])
    P = np.array(b_data, dtype=int).reshape(-1, 2).T
    C = np.dot(K, P) % 256
    enc_bytes = C.T.flatten().tolist()
    checksum = sum(enc_bytes) % 256
    bits = ''.join([format(x, '08b') for x in ([170, 85, len(enc_bytes), checksum] + enc_bytes)])

    repeats = 5
    if len(bits) * repeats > len(flat):
        return None, "❌ ข้อมูลยาวเกินไปสำหรับขนาดไฟล์ภาพนี้ กรุณาใช้ภาพที่ใหญ่ขึ้น", gr.update(visible=False, value="")

    for idx in range(len(bits) * repeats):
        bit = int(bits[idx % len(bits)])
        flat[idx] = (flat[idx] & 0xFE) | bit

    stego_arr = flat.reshape(orig_arr.shape)
    mse = np.mean((orig_arr.astype(np.float32) - stego_arr.astype(np.float32)) ** 2)
    psnr = 20 * math.log10(255.0 / math.sqrt(mse)) if mse > 0 else 100.0

    steps = (f"📐 เบื้องหลังการคำนวณเข้ารหัสและฝังลายน้ำ (Hill Cipher Mod 256 + LSB)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
             f"1. สแกนป้องกันการแอบอ้างซ้ำซ้อน: ผ่าน (ไม่พบลายน้ำเดิมในเอกสาร)\n"
             f"2. เมทริกซ์กุญแจ K = [[3, 3], [2, 5]]  |  det(K) = 9 (เลขคี่: gcd(9, 256) = 1)\n"
             f"3. ตัวอย่างการคูณเข้ารหัสหลักที่ 1: C₁ ≡ K × [{P[0,0]}, {P[1,0]}]ᵀ ≡ [{C[0,0]}, {C[1,0]}]ᵀ (mod 256)\n"
             f"4. ฝังลายน้ำซ้ำ 5 รอบ (Checksum = {checksum}) | ดัชนีความคมชัด PSNR = {psnr:.2f} dB (สีเหมือนต้นฉบับ 100%)")
    return Image.fromarray(stego_arr), f"✅ บันทึกลายน้ำรับรองสำเร็จ! (ความคมชัด PSNR: {psnr:.2f} dB) กดดาวน์โหลดไฟล์ .png มุมขวาบนได้เลยครับ", gr.update(visible=True, value=steps)

def extract_watermark(image):
    if image is None:
        return "⚠️ กรุณาแนบเกียรติบัตรหรือภาพผลงานที่ต้องการตรวจสอบก่อนครับ", gr.update(visible=False, value="")

    dec, is_valid, C, P = read_watermark_data(image)
    if dec is None:
        return "❌ ไม่พบลายน้ำรับรองในไฟล์นี้ (อาจเป็นเอกสารที่ยังไม่ลงทะเบียน หรือถูกบีบอัด/ตัดต่อทำลายข้อมูล)", gr.update(visible=False, value="")

    status_head = "✅ เอกสาร/ผลงานของแท้ (ผ่านการตรวจสอบ Checksum 100%)" if is_valid else "⚠️ คำเตือน: ตรวจพบลายน้ำ แต่ไฟล์อาจถูกดัดแปลงแก้ไขบางส่วน"
    dec_steps = (f"📐 เบื้องหลังการตรวจสอบความถูกต้อง (Inverse Matrix Mod 256)\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                 f"1. กู้คืนบิตข้อมูลด้วยสถิติฐานนิยม (Majority Voting) จาก 5 รอบ\n"
                 f"2. เมทริกซ์ผกผัน K⁻¹ = [[29, 85], [142, 171]] (mod 256)\n"
                 f"3. ตัวอย่างการคูณถอดรหัสหลักที่ 1: P₁ ≡ K⁻¹ × [{C[0,0]}, {C[1,0]}]ᵀ ≡ [{P[0,0]}, {P[1,0]}]ᵀ (mod 256)\n"
                 f"4. แปลงรหัสไบต์ UTF-8 กลับเป็นข้อมูลยืนยันตัวตนสำเร็จ")
    return f"{status_head}\n\n📋 ข้อมูลที่ฝังรับรองไว้:\n{dec}", gr.update(visible=True, value=dec_steps)

css_style = "body, .gradio-container { font-family: sans-serif !important; background-color: #f8faf8 !important; } .banner-box { background: linear-gradient(135deg, #064e3b 0%, #059669 65%, #10b981 100%); color: #fff; padding: 22px 26px; border-radius: 18px; margin-bottom: 16px; border-bottom: 5px solid #facc15; box-shadow: 0 10px 25px rgba(6,78,59,0.2); } .badge-yellow { display: inline-block; background: #facc15; color: #064e3b; font-weight: 600; font-size: 0.82rem; padding: 4px 14px; border-radius: 999px; margin-bottom: 8px; }"

with gr.Blocks(theme=gr.themes.Soft(primary_hue="emerald", secondary_hue="amber"), css=css_style, title="ระบบรับรองเกียรติบัตรและลิขสิทธิ์ - โรงเรียนแก่งคอย") as app:
    gr.HTML('<div class="banner-box"><div class="badge-yellow">🏫 โรงเรียนแก่งคอย &nbsp;|&nbsp; สำนักงานเขตพื้นที่การศึกษามัธยมสระบุรี</div><h1 style="margin:0 0 6px 0;font-size:1.5rem;font-weight:700;color:#fff;">🛡️ ระบบฝังและตรวจสอบลายน้ำรับรองเกียรติบัตร เอกสาร และลิขสิทธิ์ทางปัญญา</h1><p style="margin:0;font-size:0.84rem;color:#ecfdf5;">โครงงานคณิตศาสตร์: การประยุกต์ใช้เมทริกซ์ฮิลล์ (Mod 256) ร่วมกับสเตกาโนกราฟีความละเอียดสูง</p></div>')

    with gr.Tab("📜 1. ออกเกียรติบัตร / ฝังลายน้ำลิขสิทธิ์"):
        with gr.Row():
            with gr.Column():
                in_img = gr.Image(type="pil", label="1. แนบไฟล์เกียรติบัตร เอกสาร หรือภาพผลงานต้นฉบับ")
                doc_type = gr.Dropdown(choices=["เกียรติบัตรอิเล็กทรอนิกส์ (E-Certificate)", "บัตรประจำตัว / เอกสารสำคัญ", "ภาพถ่าย / งานศิลปะลิขสิทธิ์"], value="เกียรติบัตรอิเล็กทรอนิกส์ (E-Certificate)", label="2. เลือกประเภทเอกสาร / ผลงาน")
                owner_in = gr.Textbox(label="3. ระบุชื่อ-นามสกุล ผู้ได้รับรางวัล / เจ้าของลิขสิทธิ์", placeholder="เช่น นายรักเรียน เพียรศึกษา")
                id_in = gr.Textbox(label="4. เลขที่เกียรติบัตร / รหัสอ้างอิง / ปีที่สร้าง (ถ้ามี)", placeholder="เช่น กค. 045/2569")
                hid_btn = gr.Button("🚀 ตรวจสอบและฝังลายน้ำรับรอง", variant="primary")
            with gr.Column():
                out_img = gr.Image(type="pil", label="ผลลัพธ์ไฟล์ที่รับรองแล้ว (คมชัดเหมือนต้นฉบับ 100% - กดดาวน์โหลดมุมขวาบน)", format="png")
                stat_out = gr.Textbox(label="สถานะการทำงาน / แจ้งเตือนการแอบอ้างซ้ำซ้อน", lines=4, interactive=False)
                math_out = gr.Textbox(label="🧮 เบื้องหลังการคำนวณทางคณิตศาสตร์", lines=5, interactive=False, visible=False)
        hid_btn.click(fn=hide_watermark, inputs=[in_img, doc_type, owner_in, id_in], outputs=[out_img, stat_out, math_out])

    with gr.Tab("🔍 2. ตรวจสอบความแท้จริงของเอกสารและลิขสิทธิ์"):
        with gr.Row():
            with gr.Column():
                stego_in = gr.Image(type="pil", label="แนบไฟล์เกียรติบัตร บัตรประจำตัว หรือภาพผลงานที่ต้องการตรวจสอบ")
                ext_btn = gr.Button("🔍 ตรวจสอบความถูกต้องทันที", variant="primary")
            with gr.Column():
                dec_out = gr.Textbox(label="ผลการตรวจสอบความแท้จริงและข้อมูลเจ้าของสิทธิ์", lines=6, interactive=False)
                dec_math = gr.Textbox(label="🧮 เบื้องหลังการคำนวณถอดรหัส", lines=5, interactive=False, visible=False)
        ext_btn.click(fn=extract_watermark, inputs=[stego_in], outputs=[dec_out, dec_math])
app.launch(
    server_name="0.0.0.0",
    server_port=int(os.environ.get("PORT", "8080")),
    share=False,
    theme=gr.themes.Soft(
        primary_hue="emerald",
        secondary_hue="amber"
    ),
    css=css_style
)
