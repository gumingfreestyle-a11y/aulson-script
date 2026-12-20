AULSON SCRIPT — ระบบสมาชิก + แอดมิน (Cloudflare Workers + D1)

สิ่งที่มี
- สมัครสมาชิกด้วยชื่อผู้ใช้และรหัสผ่าน (ขั้นต่ำ 10 ตัวอักษร)
- เข้าสู่ระบบ / ออกจากระบบ / จำสถานะด้วยคุกกี้ HttpOnly 14 วัน
- เก็บรหัสผ่านด้วย PBKDF2-SHA256 + salt ไม่เก็บรหัสผ่านจริง
- แอดมินจัดการหมวดหมู่แมพและรายการสคริปต์ได้
- API ตรวจ role จากฐานข้อมูลทุกครั้งก่อนแก้ไขข้อมูล
- ไฟล์หน้าเว็บ AULSON SCRIPT V2 เดิมเป็นหน้าแรก

ข้อกำหนด
- ต้องมีบัญชี Cloudflare และใช้งานผ่าน Chrome บน Android ได้
- ไม่ต้องส่งรหัสผ่านสมาชิกหรือรหัสเปิดสิทธิ์แอดมินให้ผู้ช่วย
- ใช้สำหรับเผยแพร่โค้ด Roblox Studio ในโปรเจกต์ที่คุณเป็นเจ้าของหรือได้รับอนุญาตเท่านั้น

ติดตั้ง (ทำบน Chrome Android)
1) เปิด https://dash.cloudflare.com/ และเข้าสู่ระบบ/สมัครบัญชี
2) เข้า Workers & Pages > Create > D1 Database สร้างชื่อ aulson-script-db
3) เปิด D1 > Console แล้ววางเนื้อหาทั้งหมดจาก schema.sql และกด Execute
4) เปิด D1 database details คัดลอก Database ID
5) แก้ wrangler.toml: แทน REPLACE_WITH_YOUR_D1_DATABASE_ID ด้วย Database ID จริง
6) ตั้ง ADMIN_USERNAME เป็นชื่อผู้ใช้ที่คุณจะใช้สมัคร (ภายหลังแจ้งชื่อผู้ใช้ได้ แต่ไม่ต้องส่งรหัสผ่าน)
7) สร้าง Worker/Pages project ที่รองรับ Wrangler deploy โดยอัปโหลดโฟลเดอร์นี้ หรือใช้ GitHub เชื่อม Cloudflare แล้ว deploy
8) ตั้ง Secret ชื่อ ADMIN_SETUP_KEY ใน Worker Settings > Variables and Secrets เป็นรหัสยาวสุ่มที่คุณเก็บไว้เอง
9) Deploy แล้วเปิด URL ของ Worker/เว็บไซต์
10) สมัครสมาชิกด้วย ADMIN_USERNAME ที่ตั้งไว้ใน wrangler.toml
11) เมื่อเข้าสู่เว็บ จะเห็นกล่องยืนยันสิทธิ์แอดมิน กรอก ADMIN_SETUP_KEY เพื่อเปิดสิทธิ์ครั้งแรก
12) เมื่อเปิดสิทธิ์สำเร็จ ปุ่มแผงแอดมินจะปรากฏขึ้น

สำคัญ
- อย่าใส่ ADMIN_SETUP_KEY ใน index.html, GitHub หรือส่งให้ใคร
- ตั้ง ADMIN_USERNAME ก่อนเปิดเว็บสาธารณะ เพื่อป้องกันคนอื่นจองชื่อแอดมินก่อน
- ADMIN_SETUP_KEY เป็นความลับฝั่งเซิร์ฟเวอร์ ต้องตั้งใน Worker Secrets เท่านั้น
- โค้ดชุดนี้เป็น starter build ควรทดสอบบน URL ของตัวเองก่อนเผยแพร่จริง
- ระบบโฆษณา/ปลดล็อกสคริปต์ยังไม่ได้เชื่อมต่อกับผู้ให้บริการโฆษณา
- การเพิ่มสคริปต์ในหน้าแอดมินจะเก็บโค้ดไว้ใน D1; ใช้เฉพาะโค้ดที่คุณมีสิทธิ์เผยแพร่

ถ้าใช้ GitHub เชื่อมกับ Cloudflare Workers Builds
- อัปโหลดไฟล์และโฟลเดอร์ทั้งหมดในชุดนี้เข้า repository ใหม่
- ใน Cloudflare เลือก Workers & Pages > Create > Connect to Git
- ตั้ง build command เป็น: npm run deploy
- ตั้ง root directory เป็นโฟลเดอร์ AULSON_MEMBERSHIP_SYSTEM (ถ้าอัปโหลดเนื้อหาด้านในขึ้น root ให้ปล่อยว่าง)
- ก่อน deploy ต้องแก้ database_id ใน wrangler.toml และตั้ง Secret ADMIN_SETUP_KEY ในหน้า Worker Settings > Variables and Secrets
