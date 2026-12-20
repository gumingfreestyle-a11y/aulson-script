const SESSION_DAYS = 14;
const ITERATIONS = 310000;
const enc = new TextEncoder();
const json = (data, status=200, headers={}) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store', ...headers}});
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const randomId = (n=24) => b64(crypto.getRandomValues(new Uint8Array(n)));
async function sha(text){return b64(await crypto.subtle.digest('SHA-256',enc.encode(text)));}
async function passwordHash(password,salt){const key=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveBits']);const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:ITERATIONS,hash:'SHA-256'},key,256);return b64(bits);}
function cookieToken(req){const raw=req.headers.get('Cookie')||'';const m=raw.match(/(?:^|;\s*)aulson_session=([^;]+)/);return m?decodeURIComponent(m[1]):'';}
function cookie(value,maxAge){return `aulson_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;}
function validOrigin(req){const origin=req.headers.get('Origin');if(!origin)return true;try{return new URL(origin).host===new URL(req.url).host;}catch{return false;}}
async function body(req){try{return await req.json();}catch{return null;}}
function cleanName(s){return typeof s==='string'?s.trim():'';}
async function currentUser(req,env){const token=cookieToken(req);if(!token)return null;const hash=await sha(token);const row=await env.DB.prepare('SELECT u.id,u.username,u.role,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').bind(hash).first();if(!row||row.expires_at<Date.now())return null;return row;}
async function requireAdmin(req,env){const user=await currentUser(req,env);return user&&user.role==='admin'?user:null;}
export default {async fetch(req,env){
 const url=new URL(req.url),p=url.pathname;
 if(!p.startsWith('/api/'))return env.ASSETS ? env.ASSETS.fetch(req) : new Response('AULSON API is running.');
 if(req.method==='POST'&&!validOrigin(req))return json({error:'Origin ไม่ถูกต้อง'},403);
 try{
  if(p==='/api/register'&&req.method==='POST'){
   const b=await body(req);const username=cleanName(b?.username),password=typeof b?.password==='string'?b.password:'';
   if(!/^[\p{L}\p{N}_-]{3,24}$/u.test(username))return json({error:'ชื่อผู้ใช้ต้องยาว 3–24 ตัว และใช้ตัวอักษร ตัวเลข _ หรือ -'},400);
   if(password.length<10||password.length>128)return json({error:'รหัสผ่านต้องมี 10–128 ตัวอักษร'},400);
   const key=username.toLocaleLowerCase('en-US');const exists=await env.DB.prepare('SELECT id FROM users WHERE username_key=?').bind(key).first();if(exists)return json({error:'ชื่อนี้ถูกใช้แล้ว'},409);
   const id=randomId(16),salt=randomId(16),hash=await passwordHash(password,salt),now=Date.now();
   await env.DB.prepare('INSERT INTO users(id,username,username_key,password_hash,password_salt,role,created_at) VALUES(?,?,?,?,?,?,?)').bind(id,username,key,hash,salt,'member',now).run();
   const token=randomId(32),tokenHash=await sha(token),exp=now+SESSION_DAYS*86400000;
   await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)').bind(tokenHash,id,exp,now).run();
   return json({ok:true,user:{username,role:'member'}},201,{'set-cookie':cookie(token,SESSION_DAYS*86400)});
  }
  if(p==='/api/login'&&req.method==='POST'){
   const b=await body(req),username=cleanName(b?.username),password=typeof b?.password==='string'?b.password:'';const row=await env.DB.prepare('SELECT * FROM users WHERE username_key=?').bind(username.toLocaleLowerCase('en-US')).first();
   if(!row||await passwordHash(password,row.password_salt)!==row.password_hash)return json({error:'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง'},401);
   const token=randomId(32),now=Date.now();await env.DB.prepare('INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)').bind(await sha(token),row.id,now+SESSION_DAYS*86400000,now).run();
   return json({ok:true,user:{username:row.username,role:row.role}},200,{'set-cookie':cookie(token,SESSION_DAYS*86400)});
  }
  if(p==='/api/logout'&&req.method==='POST'){const t=cookieToken(req);if(t)await env.DB.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(t)).run();return json({ok:true},200,{'set-cookie':cookie('',0)});}
  if(p==='/api/me'&&req.method==='GET'){const u=await currentUser(req,env);return u?json({user:{username:u.username,role:u.role}}):json({user:null});}
  if(p==='/api/config'&&req.method==='GET')return json({adminUsername:env.ADMIN_USERNAME||''});
  if(p==='/api/admin/claim'&&req.method==='POST'){
   const u=await currentUser(req,env);if(!u)return json({error:'กรุณาเข้าสู่ระบบก่อน'},401);
   const b=await body(req);if(!env.ADMIN_SETUP_KEY||!env.ADMIN_USERNAME)return json({error:'ยังไม่ได้ตั้งค่าผู้ดูแลระบบ'},503);
   if(u.username.toLocaleLowerCase('en-US')!==env.ADMIN_USERNAME.toLocaleLowerCase('en-US')||typeof b?.setupKey!=='string'||b.setupKey!==env.ADMIN_SETUP_KEY)return json({error:'ข้อมูลยืนยันแอดมินไม่ถูกต้อง'},403);
   const admins=await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();if(admins.n>0&&u.role!=='admin')return json({error:'ระบบมีผู้ดูแลแล้ว ไม่สามารถใช้รหัสเริ่มต้นซ้ำได้'},409);
   await env.DB.prepare("UPDATE users SET role='admin' WHERE id=?").bind(u.id).run();return json({ok:true,message:'เปิดสิทธิ์แอดมินแล้ว'});
  }
  if(p==='/api/categories'&&req.method==='GET')return json({categories:await env.DB.prepare('SELECT id,name,cover_url FROM categories ORDER BY created_at').all().then(x=>x.results)});
  if(p==='/api/scripts'&&req.method==='GET')return json({scripts:await env.DB.prepare('SELECT s.id,s.name,s.description,s.version,s.author,s.code,c.name AS game FROM scripts s JOIN categories c ON c.id=s.category_id ORDER BY s.created_at DESC').all().then(x=>x.results)});
  if(p.startsWith('/api/admin/')){
   const admin=await requireAdmin(req,env);if(!admin)return json({error:'ต้องใช้บัญชีแอดมิน'},403);
   if(p==='/api/admin/categories'&&req.method==='POST'){const b=await body(req),name=cleanName(b?.name),cover=cleanName(b?.coverUrl);if(!name||name.length>50||cover.length>1000)return json({error:'ข้อมูลหมวดหมู่ไม่ถูกต้อง'},400);const id=randomId(12);await env.DB.prepare('INSERT INTO categories(id,name,cover_url,created_at) VALUES(?,?,?,?)').bind(id,name,cover,Date.now()).run();return json({ok:true,id});}
   const cat=p.match(/^\/api\/admin\/categories\/([^/]+)$/);if(cat&&req.method==='PUT'){const b=await body(req);await env.DB.prepare('UPDATE categories SET name=?,cover_url=? WHERE id=?').bind(cleanName(b?.name),cleanName(b?.coverUrl),cat[1]).run();return json({ok:true});}if(cat&&req.method==='DELETE'){await env.DB.prepare('DELETE FROM categories WHERE id=?').bind(cat[1]).run();return json({ok:true});}
   if(p==='/api/admin/scripts'&&req.method==='POST'){const b=await body(req);if(!b||!b.categoryId||!cleanName(b.name))return json({error:'กรอกชื่อและหมวดหมู่ก่อน'},400);const id=randomId(12),now=Date.now();await env.DB.prepare('INSERT INTO scripts(id,category_id,name,description,version,author,code,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)').bind(id,b.categoryId,cleanName(b.name),cleanName(b.description),cleanName(b.version)||'1.0.0',cleanName(b.author)||'AULSON',typeof b.code==='string'?b.code:'',now,now).run();return json({ok:true,id});}
   const sc=p.match(/^\/api\/admin\/scripts\/([^/]+)$/);if(sc&&req.method==='PUT'){const b=await body(req);await env.DB.prepare('UPDATE scripts SET category_id=?,name=?,description=?,version=?,author=?,code=?,updated_at=? WHERE id=?').bind(b.categoryId,cleanName(b.name),cleanName(b.description),cleanName(b.version)||'1.0.0',cleanName(b.author)||'AULSON',typeof b.code==='string'?b.code:'',Date.now(),sc[1]).run();return json({ok:true});}if(sc&&req.method==='DELETE'){await env.DB.prepare('DELETE FROM scripts WHERE id=?').bind(sc[1]).run();return json({ok:true});}
  }
  return json({error:'ไม่พบ API'},404);
 }catch(e){return json({error:'เกิดข้อผิดพลาดของเซิร์ฟเวอร์'},500);}
}};
