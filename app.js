/* ============================================================
   وَصْل — منطق نظام تسجيل الدخول (واجهة تجريبية كاملة، دون تحقق من الهوية)
   - التخزين: localStorage (المستخدمون) + sessionStorage/localStorage (الجلسة)
   - كلمات المرور: SHA-256 مع ملح عشوائي لكل مستخدم (لا تُحفظ أبدًا بنص صريح)
   ============================================================ */
'use strict';

const USERS_KEY = 'wasl_users_v1';
const SESSION_KEY = 'wasl_session_v1';
const ATTEMPTS_KEY = 'wasl_attempts_v1';
const RESET_KEY = 'wasl_reset_v1';
const MAX_ATTEMPTS = 5;
const LOCK_MS = 30 * 1000;
const REMEMBER_MS = 7 * 24 * 60 * 60 * 1000;
/* حساب الإدارة (تجريبي محليًا — في الإنتاج يُتحقق على الخادم) */
const ADMIN_USERNAME = 'hanan elbahai';
const ADMIN_PASSWORD = '6532885';
const ADMIN_SESSION_KEY = 'wasl_admin_v1';
const SESSION_MS = 12 * 60 * 60 * 1000;

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

/* ---------- أدوات التخزين ---------- */
function readJSON(key, fallback){
  try { const v = localStorage.getItem(key); return v ? JSON.parse(v) : fallback; }
  catch { return fallback; }
}
function writeJSON(key, value){
  try { localStorage.setItem(key, JSON.stringify(value)); } catch {}
}
function readSessionJSON(key, fallback){
  try { const v = sessionStorage.getItem(key); return v ? JSON.parse(v) : fallback; }
  catch { return fallback; }
}
function writeJSONTo(storage, key, value){
  try { storage.setItem(key, JSON.stringify(value)); } catch {}
}

/* ---------- التجزئة والملح ---------- */
function randomHex(bytes){
  if (window.crypto?.getRandomValues){
    const arr = new Uint8Array(bytes);
    crypto.getRandomValues(arr);
    return [...arr].map(b => b.toString(16).padStart(2, '0')).join('');
  }
  let out = '';
  for (let i = 0; i < bytes * 2; i++) out += Math.floor(Math.random() * 16).toString(16);
  return out;
}
async function hashPassword(salt, password){
  const payload = `${salt}::${password}`;
  if (window.crypto?.subtle?.digest){
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  }
  // بديل عند فتح الملف محليًا دون سياق آمن
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let round = 0; round < 4; round++){
    for (let i = 0; i < payload.length; i++){
      const ch = payload.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  }
  return ((h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0')).repeat(16);
}

/* ---------- المستخدمون ---------- */
function getUsers(){ return readJSON(USERS_KEY, []); }
function saveUsers(users){ writeJSON(USERS_KEY, users); }
function findUser(email){ return getUsers().find(u => u.email === email) || null; }

async function createUser({name, email, password, provider = 'البريد الإلكتروني', details = null}){
  const salt = randomHex(16);
  const user = {
    id: randomHex(8),
    name: name.trim(),
    email: email.trim().toLowerCase(),
    salt: password ? salt : null,
    passHash: password ? await hashPassword(salt, password) : null,
    provider,
    student: details?.student || null,
    guardian: details?.guardian || null,
    createdAt: Date.now(),
  };
  const users = getUsers();
  users.push(user);
  saveUsers(users);
  return user;
}
async function updateUser(user){
  const users = getUsers().map(u => (u.id === user.id ? user : u));
  saveUsers(users);
}
/* ---------- الجلسة ---------- */
function getSession(){
  const s = readSessionJSON(SESSION_KEY, null) || readJSON(SESSION_KEY, null);
  if (!s) return null;
  if (Date.now() > s.expiresAt){ clearSession(); return null; }
  return s;
}
function setSession(user, remember){
  const data = { userId: user.id, remember: !!remember, expiresAt: Date.now() + (remember ? REMEMBER_MS : SESSION_MS) };
  const storage = remember ? localStorage : sessionStorage;
  writeJSONTo(storage, SESSION_KEY, data);
  if (remember) sessionStorage.removeItem(SESSION_KEY); else localStorage.removeItem(SESSION_KEY);
  return data;
}
function clearSession(){
  localStorage.removeItem(SESSION_KEY);
  sessionStorage.removeItem(SESSION_KEY);
}

/* ---------- محاولات الدخول الفاشلة ---------- */
function clearAttempts(email){
  const all = readJSON(ATTEMPTS_KEY, {});
  delete all[email];
  writeJSON(ATTEMPTS_KEY, all);
}

/* ---------- التحقق ---------- */
function toWesternDigits(v){
  return String(v).replace(/[٠-٩]/g, d => String(d.charCodeAt(0) - 0x660)).replace(/[۰-۹]/g, d => String(d.charCodeAt(0) - 0x6F0));
}
const isTenDigits = v => /^\d{10}$/.test(v);
const isSaudiPhone = v => /^05\d{8}$/.test(v);
function isPastDate(v){
  if (!v) return false;
  const d = new Date(v + 'T00:00:00');
  if (isNaN(d)) return false;
  const today = new Date(); today.setHours(23, 59, 59, 999);
  return d <= today;
}
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const isEmail = v => EMAIL_RE.test(v.trim());
function setFieldError(inputId, errorId, msg){
  const input = document.getElementById(inputId);
  const err = document.getElementById(errorId);
  if (input) input.setAttribute('aria-invalid', 'true');
  if (err){ err.querySelector('span').textContent = msg; err.hidden = false; }
}
function clearFieldError(inputId, errorId){
  const input = document.getElementById(inputId);
  const err = document.getElementById(errorId);
  if (input) input.removeAttribute('aria-invalid');
  if (err){ err.hidden = true; err.querySelector('span').textContent = ''; }
}
function showAlert(boxId, titleId, textId, title, text){
  const box = document.getElementById(boxId);
  document.getElementById(titleId).textContent = title;
  document.getElementById(textId).textContent = text;
  box.hidden = false;
  box.classList.remove('panel-enter'); void box.offsetWidth; box.classList.add('panel-enter');
}
function hideAlert(boxId){ document.getElementById(boxId).hidden = true; }

/* ---------- الإشعارات العائمة ---------- */
let toastTimer = null;
function showToast(message, type = 'success'){
  const toast = $('#toast');
  const icon = $('#toastIcon');
  $('#toastText').textContent = message;
  icon.setAttribute('href', type === 'error' ? '#i-alert' : type === 'info' ? '#i-info' : '#i-check');
  toast.hidden = false;
  toast.classList.remove('toast-in'); void toast.offsetWidth;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toast.hidden = true; }, 4500);
}
$('#toastClose').addEventListener('click', () => { $('#toast').hidden = true; clearTimeout(toastTimer); });

/* ---------- حالة التحميل على الأزرار ---------- */
function setLoading(btn, loading, loadingText){
  const label = btn.querySelector('.btn-label');
  const spinner = btn.querySelector('.spinner');
  btn.disabled = loading;
  if (label){
    if (loading){
      if (!label.dataset.original) label.dataset.original = label.textContent;
      label.textContent = loadingText;
    } else if (label.dataset.original){
      label.textContent = label.dataset.original;
    }
  }
  if (spinner) spinner.hidden = !loading;
}
const delay = ms => new Promise(r => setTimeout(r, ms));

/* ---------- إظهار/إخفاء كلمة المرور + تنبيه Caps Lock ---------- */
/* ---------- مسح الأخطاء أثناء الكتابة ---------- */
const errorMap = {
  adminUsername: 'errAdminUsername', adminPassword: 'errAdminPassword',
  stuName: 'errStuName', stuId: 'errStuId', stuDob: 'errStuDob', stuGrade: 'errStuGrade',
  guaName: 'errGuaName', guaId: 'errGuaId', guaDob: 'errGuaDob', guaEmail: 'errGuaEmail', guaPhone: 'errGuaPhone', guaPhone2: 'errGuaPhone2',
};
Object.entries(errorMap).forEach(([id, errId]) => {
  const el = document.getElementById(id);
  if (el){
    el.addEventListener('input', () => clearFieldError(id, errId));
    el.addEventListener('change', () => clearFieldError(id, errId));
  }
});

/* تحويل الأرقام العربية إلى إنجليزية واقتصار الحقول الرقمية على الأرقام */
$$('.num-field').forEach(el => {
  el.addEventListener('input', () => { el.value = toWesternDigits(el.value).replace(/\D/g, '').slice(0, 10); });
});

/* ---------- روابط تجريبية ومساعدة ---------- */
$$('.demo-link').forEach(a => a.addEventListener('click', e => {
  e.preventDefault();
  showToast('هذا الرابط تجريبي في هذا العرض — الصفحة الحقيقية تُربط لاحقًا عند النشر.', 'info');
}));
$('#helpBtn').addEventListener('click', () =>
  showToast('لأي مساعدة: جرّب الحساب التجريبي الموضح أسفل النموذج، أو تواصل مع الدعم بعد النشر.', 'info'));

/* ============================================================
   إنشاء حساب
   ============================================================ */
$('#registerForm').addEventListener('submit', async e => {
  e.preventDefault();
  hideAlert('registerAlert');
  const btn = $('#registerSubmit');
  let valid = true, firstBad = null;

  const mark = (inputId, errId, msg) => { setFieldError(inputId, errId, msg); if (!firstBad) firstBad = inputId; valid = false; };

  const student = {
    name: $('#stuName').value.trim(),
    id: toWesternDigits($('#stuId').value).replace(/\D/g, ''),
    dob: $('#stuDob').value,
    grade: $('#stuGrade').value,
  };
  const guardian = {
    name: $('#guaName').value.trim(),
    id: toWesternDigits($('#guaId').value).replace(/\D/g, ''),
    dob: $('#guaDob').value,
    email: $('#guaEmail').value.trim().toLowerCase(),
    phone: toWesternDigits($('#guaPhone').value).replace(/\D/g, ''),
    phone2: toWesternDigits($('#guaPhone2').value).replace(/\D/g, ''),
  };

  if (student.name.length < 3) mark('stuName', 'errStuName', 'أدخل اسم الطالب الكامل (3 أحرف على الأقل).');
  if (!isTenDigits(student.id)) mark('stuId', 'errStuId', 'رقم هوية الطالبة يجب أن يكون 10 أرقام بالضبط — تحقق من الرقم وأعد كتابته.');
  if (!student.dob) mark('stuDob', 'errStuDob', 'اختر تاريخ ميلاد الطالب من التقويم.');
  else if (!isPastDate(student.dob)) mark('stuDob', 'errStuDob', 'تاريخ الميلاد لا يمكن أن يكون في المستقبل — اختر تاريخًا صحيحًا.');
  if (!student.grade) mark('stuGrade', 'errStuGrade', 'اختر صف الطالب من القائمة.');

  if (guardian.name.length < 3) mark('guaName', 'errGuaName', 'أدخل اسم ولي الأمر الكامل (3 أحرف على الأقل).');
  if (!isTenDigits(guardian.id)) mark('guaId', 'errGuaId', 'رقم هوية ولي الأمر يجب أن يكون 10 أرقام بالضبط — تحقق من الرقم وأعد كتابته.');
  if (!guardian.dob) mark('guaDob', 'errGuaDob', 'اختر تاريخ ميلاد ولي الأمر من التقويم.');
  else if (!isPastDate(guardian.dob)) mark('guaDob', 'errGuaDob', 'تاريخ الميلاد لا يمكن أن يكون في المستقبل — اختر تاريخًا صحيحًا.');
  if (!isEmail(guardian.email)) mark('guaEmail', 'errGuaEmail', 'أدخل بريدًا إلكترونيًا صحيحًا لولي الأمر مثل name@example.com.');
  else if (findUser(guardian.email)) mark('guaEmail', 'errGuaEmail', 'يوجد حساب مرتبط بهذا البريد في هذا الجهاز. استخدم بريدًا آخر.');
  if (!isSaudiPhone(guardian.phone)) mark('guaPhone', 'errGuaPhone', 'رقم الجوال يجب أن يبدأ بـ 05 ويتكون من 10 أرقام — تحقق ثم أعد الكتابة.');
  if (guardian.phone2 && !isSaudiPhone(guardian.phone2)) mark('guaPhone2', 'errGuaPhone2', 'رقم الجوال الآخر يجب أن يبدأ بـ 05 ويتكون من 10 أرقام، أو اترك الحقل فارغًا.');
  else if (guardian.phone2 && guardian.phone2 === guardian.phone) mark('guaPhone2', 'errGuaPhone2', 'رقم الجوال الآخر يجب أن يختلف عن الرقم الأول.');


  if (!$('#agreeTerms').checked){
    setFieldError('agreeTerms', 'errAgree', 'يجب الموافقة على الشروط والأحكام لإنشاء الحساب.');
    if (!firstBad) firstBad = 'agreeTerms';
    valid = false;
  } else clearFieldError('agreeTerms', 'errAgree');

  if (!valid){
    showAlert('registerAlert', 'registerAlertTitle', 'registerAlertText',
      'راجع الحقول المؤشرة', 'أصلح الأخطاء الظاهرة تحت الحقول ثم اضغط «إنشاء الحساب» مرة أخرى.');
    document.getElementById(firstBad)?.focus();
    return;
  }

  setLoading(btn, true, 'جارٍ تسجيل البيانات…');
  await delay(620);
  const user = await createUser({name: guardian.name, email: guardian.email, password: null, provider: 'نموذج التسجيل', details: {student, guardian}});
  setLoading(btn, false);
  setSession(user, false);
  e.target.reset();
  enterDashboard(user);
  showToast(`تم تسجيل البيانات بنجاح، ${user.name.split(' ')[0]}. أهلًا بك في وَصْل.`, 'success');
});

/* ============================================================
   لوحة التحكم
   ============================================================ */
const dateFmt = new Intl.DateTimeFormat('ar-u-nu-latn-ca-gregory', {dateStyle: 'full'});
const dateTimeFmt = new Intl.DateTimeFormat('ar-u-nu-latn-ca-gregory', {dateStyle: 'medium', timeStyle: 'short'});

function initials(name){
  return name.trim().split(/\s+/).slice(0, 2).map(w => w[0]).join('');
}
let currentUser = null;

function enterDashboard(user){
  currentUser = user;
  const session = getSession();
  $('#authView').hidden = true;
  $('#adminGateView').hidden = true;
  $('#adminView').hidden = true;
  const dash = $('#dashboardView');
  dash.hidden = false;

  $('#dashGreeting').textContent = `أهلاً، ${user.name.split(' ')[0]}`;
  $('#dashDate').textContent = dateFmt.format(new Date());
  $('#infoName').textContent = user.name;
  $('#infoEmail').textContent = user.email;
  $('#infoCreated').textContent = dateTimeFmt.format(new Date(user.createdAt));
  $('#infoProvider').textContent = user.provider;
  $('#infoSessionExpiry').textContent = session ? dateTimeFmt.format(new Date(session.expiresAt)) : '—';
  $('#chipName').textContent = user.name;
  $('#chipEmail').textContent = user.email;
  $('#avatarChip').textContent = initials(user.name);
  /* ملخص بيانات الطالب وولي الأمر */
  const hasDetails = !!(user.student && user.guardian);
  $('#sumEmpty').hidden = hasDetails;
  $('#sumContent').hidden = !hasDetails;
  if (hasDetails){
    const fmtDob = v => {
      if (!v) return '—';
      const [y, m, d] = v.split('-').map(Number);
      return dateTimeFmt.format(new Date(y, m - 1, d)).replace(/\s\d{1,2}:\d{2}\s?[صم]*$/, '').replace(/^[،,.\s]+/, '').replace(/[،,.\s]+$/, '');
    };
    const maskId = v => v && v.length >= 5 ? v.slice(0, 3) + '•••••' + v.slice(-2) : (v || '—');
    $('#sumStuName').textContent = user.student.name || '—';
    $('#sumStuId').textContent = maskId(user.student.id);
    $('#sumStuDob').textContent = fmtDob(user.student.dob);
    $('#sumStuGrade').textContent = user.student.grade || '—';
    $('#sumGuaName').textContent = user.guardian.name || '—';
    $('#sumGuaId').textContent = maskId(user.guardian.id);
    $('#sumGuaDob').textContent = fmtDob(user.guardian.dob);
    $('#sumGuaEmail').textContent = user.guardian.email || '—';
    $('#sumGuaPhone').textContent = user.guardian.phone || '—';
    $('#sumGuaPhone2Row').hidden = !user.guardian.phone2;
    if (user.guardian.phone2) $('#sumGuaPhone2').textContent = user.guardian.phone2;
  }
  window.scrollTo({top: 0});
  document.title = 'وَصْل | لوحة التحكم';
}
function exitDashboard(message){
  currentUser = null;
  clearSession();
  $('#dashboardView').hidden = true;
  $('#adminGateView').hidden = true;
  $('#adminView').hidden = true;
  $('#authView').hidden = false;
  document.title = 'وَصْل | نموذج تحديث وتسجيل بيانات الطالب';
  $('#registerForm').reset();
  if (message) showToast(message, 'success');
  $('#stuName').focus();
}
$$('.logout-btn').forEach(b => b.addEventListener('click', () => exitDashboard('تم تسجيل الخروج بنجاح. إلى اللقاء!')));

/* حذف الحساب */
$('#deleteBtn').addEventListener('click', () => {
  $('#deleteConfirmBox').hidden = false;
  $('#deleteCancelBtn').focus();
});
$('#deleteCancelBtn').addEventListener('click', () => {
  $('#deleteConfirmBox').hidden = true;
  $('#deleteBtn').focus();
});
$('#deleteConfirmBtn').addEventListener('click', () => {
  if (!currentUser) return;
  const email = currentUser.email;
  saveUsers(getUsers().filter(u => u.id !== currentUser.id));
  clearAttempts(email);
  $('#deleteConfirmBox').hidden = true;
  exitDashboard('تم حذف الحساب وبياناته نهائيًا من هذا المتصفح.');
});


/* فحص انتهاء الجلسة دوريًا */
setInterval(() => {
  if (currentUser && !getSession()){
    exitDashboard('انتهت صلاحية جلستك. سجّل دخولك مرة أخرى للمتابعة.');
  }
}, 30000);


/* ============================================================
   لوحة الإدارة (مقيدة بحساب إداري) + تصدير Excel/CSV
   تنبيه: هذه بوابة تجريبية تعمل محليًا في المتصفح دون خادم.
   ============================================================ */
let adminReturnTo = 'auth';
function isAdmin(){
  try { return !!sessionStorage.getItem(ADMIN_SESSION_KEY); } catch { return false; }
}
function showOnlyView(selector){
  ['#authView', '#adminGateView', '#adminView', '#dashboardView'].forEach(id => {
    const el = $(id);
    if (el) el.hidden = id !== selector;
  });
  window.scrollTo({top: 0});
}
function openAdmin(){
  adminReturnTo = !$('#dashboardView').hidden ? 'dashboard' : 'auth';
  if (isAdmin()){
    renderAdmin();
    showOnlyView('#adminView');
    document.title = 'وَصْل | لوحة الإدارة';
  } else {
    showOnlyView('#adminGateView');
    document.title = 'وَصْل | دخول الإدارة';
    setTimeout(() => $('#adminUsername')?.focus(), 60);
  }
}
$('#adminLink')?.addEventListener('click', openAdmin);
$$('.admin-open-btn').forEach(b => b.addEventListener('click', openAdmin));

$('#adminBackBtn')?.addEventListener('click', () => {
  if (adminReturnTo === 'dashboard'){ showOnlyView('#dashboardView'); document.title = 'وَصْل | لوحة التحكم'; }
  else { showOnlyView('#authView'); document.title = 'وَصْل | نموذج تحديث وتسجيل بيانات الطالب'; }
});

/* إظهار/إخفاء كلمة مرور الإدارة + تنبيه Caps Lock */
$('#adminPwToggle')?.addEventListener('click', () => {
  const btn = $('#adminPwToggle'), input = $('#adminPassword');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  btn.setAttribute('aria-pressed', String(show));
  btn.setAttribute('aria-label', show ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور');
  btn.querySelector('.icon-eye').hidden = show;
  btn.querySelector('.icon-eye-off').hidden = !show;
  input.focus();
});
$('#adminPassword')?.addEventListener('keydown', e => {
  if (e.getModifierState) $('#capsAdmin').hidden = !e.getModifierState('CapsLock');
});
$('#adminPassword')?.addEventListener('keyup', e => {
  if (e.getModifierState) $('#capsAdmin').hidden = !e.getModifierState('CapsLock');
});


$('#adminForm')?.addEventListener('submit', async e => {
  e.preventDefault();
  hideAlert('adminAlert');
  const username = $('#adminUsername').value.trim().toLowerCase();
  const pw = $('#adminPassword').value;
  const btn = $('#adminSubmit');
  let valid = true;
  if (!username){ setFieldError('adminUsername', 'errAdminUsername', 'أدخل اسم مستخدم الإدارة.'); valid = false; }
  if (!pw){ setFieldError('adminPassword', 'errAdminPassword', 'أدخل كلمة مرور الإدارة.'); valid = false; }
  if (!valid) return;
  setLoading(btn, true, 'جارٍ التحقق…');
  await delay(520);
  setLoading(btn, false);
  if (username === ADMIN_USERNAME && pw === ADMIN_PASSWORD){
    try { sessionStorage.setItem(ADMIN_SESSION_KEY, JSON.stringify({username, at: Date.now()})); } catch {}
    e.target.reset();
    renderAdmin();
    showOnlyView('#adminView');
    document.title = 'وَصْل | لوحة الإدارة';
    showToast('مرحبًا بك في لوحة الإدارة. الوصول مقيد بحساب الإدارة فقط.', 'success');
  } else {
    showAlert('adminAlert', 'adminAlertTitle', 'adminAlertText',
      'تعذّر دخول لوحة الإدارة',
      'بيانات الإدارة غير صحيحة. تحقق من اسم المستخدم وكلمة المرور وحاول مرة أخرى — هذه المنطقة للإدارة فقط.');
    $('#adminPassword').select();
  }
});

$('#adminLogoutBtn')?.addEventListener('click', () => {
  try { sessionStorage.removeItem(ADMIN_SESSION_KEY); } catch {}
  showOnlyView('#authView');
  document.title = 'وَصْل | نموذج تحديث وتسجيل بيانات الطالب';
  showToast('تم تسجيل الخروج من لوحة الإدارة.', 'success');
});

/* ---------- عرض السجلات ---------- */
function adminCell(text, cls){
  const td = document.createElement('td');
  td.textContent = text ?? '—';
  if (cls) td.className = cls;
  return td;
}
function renderAdmin(){
  const tbody = $('#adminTbody');
  if (!tbody) return;
  const users = getUsers().slice().sort((a, b) => b.createdAt - a.createdAt);
  const todayStr = new Date().toDateString();
  $('#statTotal').textContent = String(users.length);
  $('#statComplete').textContent = String(users.filter(u => u.student && u.guardian).length);
  $('#statToday').textContent = String(users.filter(u => new Date(u.createdAt).toDateString() === todayStr).length);

  const q = ($('#adminSearch')?.value || '').trim().toLowerCase();
  const filtered = q
    ? users.filter(u => [u.name, u.email, u.student?.name, u.student?.id, u.student?.grade, u.guardian?.name, u.guardian?.id, u.guardian?.phone, u.guardian?.phone2].filter(Boolean).join(' ').toLowerCase().includes(q))
    : users;

  tbody.replaceChildren();
  filtered.forEach((u, idx) => {
    const tr = document.createElement('tr');
    tr.appendChild(adminCell(String(idx + 1)));
    tr.appendChild(adminCell(u.guardian?.name || u.name || '—'));
    tr.appendChild(adminCell(u.guardian?.email || u.email || '—', 'num-cell'));
    tr.appendChild(adminCell(u.student?.name || '—'));
    tr.appendChild(adminCell(u.student?.id || '—', 'num-cell'));
    tr.appendChild(adminCell(u.student?.grade || '—'));
    tr.appendChild(adminCell(u.guardian?.phone || '—', 'num-cell'));
    tr.appendChild(adminCell(dateTimeFmt.format(new Date(u.createdAt))));
    const actionTd = document.createElement('td');
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn-danger-ghost btn-sm';
    del.textContent = 'حذف';
    del.addEventListener('click', () => {
      if (!del.dataset.confirm){
        del.dataset.confirm = '1';
        del.textContent = 'تأكيد الحذف؟';
        del.classList.add('confirming');
        setTimeout(() => { if (del.isConnected){ delete del.dataset.confirm; del.textContent = 'حذف'; del.classList.remove('confirming'); } }, 3500);
        return;
      }
      saveUsers(getUsers().filter(x => x.id !== u.id));
      if (currentUser && currentUser.id === u.id){ currentUser = null; clearSession(); }
      renderAdmin();
      showToast('تم حذف السجل نهائيًا من هذا الجهاز.', 'success');
    });
    actionTd.appendChild(del);
    tr.appendChild(actionTd);
    tbody.appendChild(tr);
  });

  if (!filtered.length){
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 9;
    td.className = 'empty-cell';
    td.textContent = q
      ? 'لا توجد نتائج مطابقة لبحثك. جرّب كلمة أخرى أو امسح البحث.'
      : 'لا يوجد أي مسجلين بعد — ستظهر السجلات هنا فور إرسال النموذج من هذا الجهاز.';
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  $('#adminCountText').textContent = `عرض ${filtered.length} من أصل ${users.length} سجل مسجل في هذا الجهاز.`;
  const noData = !users.length;
  if ($('#exportBtn')) $('#exportBtn').disabled = noData;
  if ($('#exportCsvBtn')) $('#exportCsvBtn').disabled = noData;
}
$('#adminSearch')?.addEventListener('input', renderAdmin);

/* ---------- تصدير البيانات ---------- */
const EXPORT_HEADERS = ['اسم ولي الأمر (الحساب)', 'بريد ولي الأمر (الحساب)', 'تاريخ التسجيل', 'طريقة التسجيل',
  'اسم الطالب', 'رقم هوية الطالبة', 'تاريخ ميلاد الطالب', 'الصف',
  'اسم ولي الأمر', 'رقم هوية ولي الأمر', 'تاريخ ميلاد ولي الأمر', 'البريد الإلكتروني لولي الأمر', 'رقم الجوال', 'رقم جوال آخر'];
function fmtExportDate(ts){
  const d = new Date(ts), pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function exportRows(){
  return getUsers().slice().sort((a, b) => a.createdAt - b.createdAt).map(u => [
    u.guardian?.name || u.name || '', u.guardian?.email || u.email || '', fmtExportDate(u.createdAt), u.provider || '',
    u.student?.name || '', u.student?.id || '', u.student?.dob || '', u.student?.grade || '',
    u.guardian?.name || '', u.guardian?.id || '', u.guardian?.dob || '', u.guardian?.email || '', u.guardian?.phone || '', u.guardian?.phone2 || '',
  ]);
}
function fileStamp(){
  const d = new Date(), pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}`;
}
function downloadBlob(blob, filename){
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function exportCSV(){
  const rows = exportRows();
  if (!rows.length){ showToast('لا توجد بيانات للتصدير بعد.', 'error'); return; }
  const esc = v => /[",\n]/.test(v) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v);
  const csv = '﻿' + [EXPORT_HEADERS, ...rows].map(r => r.map(esc).join(',')).join('\r\n');
  downloadBlob(new Blob([csv], {type: 'text/csv;charset=utf-8'}), `wasl-students-${fileStamp()}.csv`);
  showToast(`تم تصدير ${rows.length} سجل إلى ملف CSV.`, 'success');
}

/* كاتب ملفات Excel (.xlsx) دون أي مكتبات خارجية: حزمة OOXML داخل ZIP */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++){
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    table[n] = c >>> 0;
  }
  return table;
})();
function crc32(bytes){
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  return (c ^ 0xFFFFFFFF) >>> 0;
}
function zipStore(files){
  const enc = new TextEncoder();
  const parts = [], central = [];
  let offset = 0;
  const dosDate = (() => {
    const d = new Date();
    const date = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    const time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
    return {date, time};
  })();
  for (const [name, content] of files){
    const data = typeof content === 'string' ? enc.encode(content) : content;
    const nameBytes = enc.encode(name);
    const crc = crc32(data);
    const local = new DataView(new ArrayBuffer(30));
    local.setUint32(0, 0x04034b50, true);
    local.setUint16(4, 20, true); local.setUint16(6, 0x0800, true); local.setUint16(8, 0, true);
    local.setUint16(10, dosDate.time, true); local.setUint16(12, dosDate.date, true);
    local.setUint32(14, crc, true); local.setUint32(18, data.length, true); local.setUint32(22, data.length, true);
    local.setUint16(26, nameBytes.length, true); local.setUint16(28, 0, true);
    parts.push(new Uint8Array(local.buffer), nameBytes, data);

    const cen = new DataView(new ArrayBuffer(46));
    cen.setUint32(0, 0x02014b50, true);
    cen.setUint16(4, 20, true); cen.setUint16(6, 20, true); cen.setUint16(8, 0x0800, true); cen.setUint16(10, 0, true);
    cen.setUint16(12, dosDate.time, true); cen.setUint16(14, dosDate.date, true);
    cen.setUint32(16, crc, true); cen.setUint32(20, data.length, true); cen.setUint32(24, data.length, true);
    cen.setUint16(28, nameBytes.length, true);
    cen.setUint32(42, offset, true);
    central.push(new Uint8Array(cen.buffer), nameBytes);
    offset += 30 + nameBytes.length + data.length;
  }
  const centralSize = central.reduce((a, b) => a + b.length, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
  end.setUint32(12, centralSize, true); end.setUint32(16, offset, true);
  return new Blob([...parts, ...central, new Uint8Array(end.buffer)],
    {type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'});
}
function xmlEsc(v){
  return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function colLetter(n){
  let s = '';
  while (n > 0){ const r = (n - 1) % 26; s = String.fromCharCode(65 + r) + s; n = Math.floor((n - 1) / 26); }
  return s;
}
function buildXLSX(rows){
  const all = [EXPORT_HEADERS, ...rows];
  const widths = [22, 28, 18, 16, 24, 16, 17, 18, 22, 16, 17, 28, 14, 14];
  const cols = widths.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join('');
  const sheetRows = all.map((row, ri) => {
    const cells = row.map((v, ci) => {
      if (v === '' || v == null) return '';
      const ref = colLetter(ci + 1) + (ri + 1);
      const style = ri === 0 ? ' s="1"' : '';
      return `<c r="${ref}"${style} t="inlineStr"><is><t xml:space="preserve">${xmlEsc(v)}</t></is></c>`;
    }).join('');
    return `<row r="${ri + 1}">${cells}</row>`;
  }).join('');
  const lastCol = colLetter(EXPORT_HEADERS.length);
  const sheet = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1:${lastCol}${all.length}"/><sheetViews><sheetView workbookViewId="0" rightToLeft="1"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews><cols>${cols}</cols><sheetData>${sheetRows}</sheetData></worksheet>`;
  const styles = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF84601F"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"><alignment horizontal="right" vertical="center" wrapText="1"/></xf></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>`;
  const workbook = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="بيانات المسجلين" sheetId="1" r:id="rId1"/></sheets></workbook>`;
  const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>`;
  const rels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`;
  const wbRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>`;
  return zipStore([
    ['[Content_Types].xml', contentTypes],
    ['_rels/.rels', rels],
    ['xl/workbook.xml', workbook],
    ['xl/_rels/workbook.xml.rels', wbRels],
    ['xl/styles.xml', styles],
    ['xl/worksheets/sheet1.xml', sheet],
  ]);
}
function exportExcel(){
  const rows = exportRows();
  if (!rows.length){ showToast('لا توجد بيانات للتصدير بعد.', 'error'); return; }
  downloadBlob(buildXLSX(rows), `wasl-students-${fileStamp()}.xlsx`);
  showToast(`تم تصدير ${rows.length} سجل إلى ملف Excel بنجاح.`, 'success');
}
$('#exportBtn')?.addEventListener('click', exportExcel);
$('#exportCsvBtn')?.addEventListener('click', exportCSV);

/* ============================================================
   الإقلاع: بذر الحساب التجريبي واستعادة الجلسة
   ============================================================ */
(async function init(){

  const session = getSession();
  if (session){
    const user = getUsers().find(u => u.id === session.userId);
    if (user) enterDashboard(user);
    else clearSession();
  }
})();
