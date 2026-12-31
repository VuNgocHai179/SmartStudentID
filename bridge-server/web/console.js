let activeSession=null; let lastRenderedSlot=-1; let lastRenderedSid=-1; let serverClockOffsetSec=0; let cachedCards=[]; let blankChip=false; let writingCard=false;
let staffToken=''; let staffProfile=null;
let apduEntries=[]; let lastApduSeq=0; let apduPaused=false; let lastAesCipherHex=''; let apduPopupOpen=false;
let dbExplorerTables=[]; let dbActiveTable=''; let dbTableOffset=0; const dbTableLimit=50; let dbTableTotalRows=0; let dbSubTab='data';
let dbRenderedCols=[]; let dbRenderedRows=[]; let dbSqlRenderedCols=[]; let dbSqlRenderedRows=[]; let cellModalRawText='';
try{staffToken=sessionStorage.getItem('smartid_staff_token')||'';}catch(e){}
function escHtml(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function clearStaffUiState(){
  admClearState(); closeFullscreenProjector(); closeCellModal(); activeSession=null; lastRenderedSlot=-1; lastRenderedSid=-1; cachedCards=[];
  dbExplorerTables=[]; dbActiveTable=''; dbTableOffset=0; dbTableTotalRows=0; dbRenderedCols=[]; dbRenderedRows=[]; dbSqlRenderedCols=[]; dbSqlRenderedRows=[];
  ['cardsListContainer','cardsTableBody','kioskBooksBody','projRosterBody','dbTableList','dbRawHead','dbRawBody','dbSchemaBody','dbSqlHead','dbSqlBody'].forEach(id=>{const el=document.getElementById(id);if(el)el.innerHTML='';});
  const ddl=document.getElementById('dbDdlBox'); if(ddl)ddl.textContent='';
  const dbm=document.getElementById('dbExplorerMeta'); if(dbm)dbm.textContent='';
  const pQr=document.getElementById('projectorQrImg'); if(pQr)pQr.removeAttribute('src');
  const fQr=document.getElementById('fsQrImg'); if(fQr)fQr.removeAttribute('src');
  const b=document.getElementById('topActiveCardBadge'); if(b){b.className='top-pill none';b.textContent='Chưa đăng nhập';}
  const l1=document.getElementById('logBox'); if(l1)l1.textContent='Sẵn sàng nạp thẻ...';
  const l2=document.getElementById('kioskApduLog'); if(l2)l2.textContent='Sẵn sàng quẹt thẻ tại Quầy Thư viện.';
  clearChipPins(); fillChipProfile(null); showChipAuth(null); document.getElementById('chipBanner').className='kiosk-banner'; document.getElementById('chipStatus').textContent='Nhấn Kiểm tra thẻ để xem trạng thái';
  ['eepromCampusPin','eepromWalletPin'].forEach(id=>{const el=document.getElementById(id);if(el)el.value='';});
  const eb=document.getElementById('eepromBanner'); if(eb)eb.className='kiosk-banner';
  const ec=document.getElementById('eepromContent'); if(ec)ec.innerHTML='';
  apduEntries=[]; lastApduSeq=0; lastAesCipherHex=''; setApduPopupOpen(false);
  const fab=document.getElementById('apduFloatingFab'); if(fab)fab.style.display='none';
  const ab=document.getElementById('apduStreamBox'); if(ab)ab.innerHTML='<div style="color:#64748b;">Đang chờ lệnh APDU từ điện thoại...</div>';
  const ir=document.getElementById('inspectResultBox'); if(ir){ir.style.display='none';ir.textContent='';}
  const tb=document.getElementById('tabBadgeApdu'); if(tb)tb.textContent='0';
  const fb=document.getElementById('fabBadgeApdu'); if(fb)fb.textContent='0';
}
const ROLE_LABELS={ADMIN:'Quản trị viên',LECTURER:'Giảng viên',LIBRARIAN:'Thủ thư',FINANCE:'Tài vụ',DEV:'Kỹ thuật viên'};
function roleLabel(r){return ROLE_LABELS[r]||r||'';}
const CHIP_FIELDS={chipSid:'studentId',chipName:'fullName',chipDob:'dob',chipClass:'className',chipDept:'department'};
function clearChipPins(){['chipPin','chipNewPin','chipNewPin2','chipAdminPass'].forEach(id=>{document.getElementById(id).value='';});}
function showChipAuth(d){
  const box=document.getElementById('chipAuthResult'); box.style.display=d&&d.challengeHex?'block':'none';
  box.innerHTML=d&&d.challengeHex?'<b>1. Chuỗi ngẫu nhiên máy tính gửi</b><br>'+escHtml(d.challengeHex)+'<br><b>2. Chữ ký thẻ trả về</b><br>'+escHtml(d.signatureHex||'Thẻ không trả chữ ký')+'<br><b>3. Kết quả</b><br>'+escHtml((d.success?'✓ ':'✗ ')+d.message):'';
}
function fillChipProfile(p){
  Object.keys(CHIP_FIELDS).forEach(id=>{document.getElementById(id).value=p?(p[CHIP_FIELDS[id]]||''):'';});
  document.getElementById('chipSid').readOnly=!!(p&&p.studentId);
}
async function chipAction(action){
  const val=id=>document.getElementById(id).value;
  const banner=document.getElementById('chipBanner');
  const show=(ok,msg)=>{banner.className='kiosk-banner '+(ok?'ok':'err');banner.textContent=(ok?'✓ ':'✗ ')+msg;};
  if(action==='CHANGE_PIN'&&val('chipNewPin')!==val('chipNewPin2')){show(false,'Hai lần nhập PIN mới không giống nhau.');return;}
  const body={action,pin:val('chipPin'),newPin:val('chipNewPin')}; if(action==='UNBLOCK')body.adminPassword=val('chipAdminPass');
  Object.keys(CHIP_FIELDS).forEach(id=>{body[CHIP_FIELDS[id]]=val(id);});
  const btns=document.querySelectorAll('.chip-btn'); btns.forEach(b=>{b.disabled=true;}); showChipAuth(null);
  try{
    const r=await authFetch('/api/reader/card',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    show(d.success,(d.message||'Không thực hiện được.')+(d.swHex?' (SW='+d.swHex+')':''));
    showChipAuth(d);
    if(d.triesLeft>=0){
      const tries=d.triesLeft===0?'<span class="pill-warn">Đang khóa PIN</span>':'<span class="pill-ok">Còn '+d.triesLeft+' lần thử PIN</span>';
      document.getElementById('chipStatus').innerHTML=tries+' &nbsp;'+escHtml((d.studentId?'Thẻ '+d.studentId+' · ':'')+(d.hasProfile?'Đã có hồ sơ':'Chưa có hồ sơ')+' · Đầu đọc: '+d.reader);
    }else if(d.swHex){document.getElementById('chipStatus').textContent='Chưa rõ trạng thái thẻ, hãy nhấn Kiểm tra thẻ';}
    if(d.success){
      if(action==='READ'||action==='WRITE') fillChipProfile(d.profile);
      if(action==='CHANGE_PIN'||action==='UNBLOCK') clearChipPins();
      if(action!=='STATUS'&&action!=='AUTH') refreshDb();
    }else if(/^(63C|6983|6984)/.test(d.swHex||'')){clearChipPins();}
  }catch(e){show(false,'Không kết nối được máy chủ. Hãy kiểm tra lại thẻ trước khi thử lại.');}
  finally{btns.forEach(b=>{b.disabled=false;});}
}
function getAllowedTabs(role){
  if(role==='ADMIN') return ['cards','manage','issue','audit','chip','kiosk','attendance','bank','fees','staff','database','home'];
  if(role==='LECTURER') return ['attendance'];
  if(role==='LIBRARIAN') return ['kiosk'];
  if(role==='FINANCE') return ['bank','fees'];
  if(role==='DEV') return ['eeprom','jcide','sqlite','monitor'];
  return [];
}
function applyStaffUi(){
  const modal=document.getElementById('staffLoginModal');
  const pill=document.getElementById('staffInfoPill');
  const btnOut=document.getElementById('btnWebLogout');
  if(!staffToken||!staffProfile){
    clearStaffUiState();
    document.getElementById('staffAvatar').textContent='';
    modal.style.display='flex'; pill.style.display='none'; btnOut.style.display='none'; document.getElementById('btnWebChangePw').style.display='none';
    return;
  }
  modal.style.display='none';
  pill.style.display='block'; pill.innerHTML=`${escHtml(staffProfile.fullName)}<small>${escHtml(roleLabel(staffProfile.role))}</small>`;
  const words=String(staffProfile.fullName||staffProfile.username||'').trim().split(/\s+/).filter(Boolean);
  document.getElementById('staffAvatar').textContent=words.length?(words.length>1?words[0][0]+words[words.length-1][0]:words[0].slice(0,2)).toUpperCase():'';
  btnOut.style.display='inline-block'; document.getElementById('btnWebChangePw').style.display='inline-block';
  document.getElementById('homeHello').textContent=staffProfile.fullName||staffProfile.username||'';
  const allowed=getAllowedTabs(staffProfile.role);
  ['home','cards','manage','issue','audit','chip','eeprom','jcide','sqlite','kiosk','attendance','bank','fees','staff','database'].forEach(t=>{
    const b=document.getElementById('tab-btn-'+t);
    if(b) b.style.display=allowed.includes(t)?'flex':'none';
  });
  const mBtn=document.getElementById('tab-btn-monitor'); if(mBtn) mBtn.style.display=allowed.includes('monitor')?'flex':'none';
  document.querySelectorAll('.nav-top').forEach(b=>{const g=[...document.querySelectorAll('.subnav .nav-group')].find(x=>x.dataset.label===b.dataset.group); b.style.display=(g&&[...g.querySelectorAll('.tab-btn')].some(x=>x.style.display!=='none'))?'flex':'none';});
  const fab=document.getElementById('apduFloatingFab'); if(fab) fab.style.display=(allowed.includes('monitor')&&!apduPopupOpen)?'inline-flex':'none';
  let curTab=''; try{curTab=localStorage.getItem('smartid_pc_tab_v2')||'';}catch(e){}
  if(curTab==='monitor'||!allowed.includes(curTab)){
    curTab='home';
  }
  switchTab(curTab);
}
async function authFetch(url,opts){
  const options=Object.assign({},opts||{});
  const headers=Object.assign({},options.headers||{});
  if(staffToken) headers['Authorization']='Bearer '+staffToken;
  options.headers=headers;
  const r=await fetch(url,options);
  if(r.status===401){
    staffToken=''; staffProfile=null;
    try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}
    applyStaffUi();
  }
  return r;
}
async function doStaffLogin(){
  const u=document.getElementById('webLoginUser').value.trim();
  const p=document.getElementById('webLoginPass').value;
  const err=document.getElementById('webLoginErr');
  err.style.display='none';
  if(!u||!p){err.textContent='Vui lòng nhập tên đăng nhập và mật khẩu.';err.style.display='block';return;}
  try{
    const r=await fetch('/api/auth/admin-login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
    const d=await r.json();
    if(r.ok&&d.status==='success'&&d.token){
      staffToken=d.token; staffProfile=d.admin||{username:u,fullName:u,role:'ADMIN'};
      try{sessionStorage.setItem('smartid_staff_token',staffToken);}catch(e){}
      document.getElementById('webLoginPass').value='';
      staffSessionReady(!!d.mustChangePassword);
    }else{
      err.textContent=d.message||'Đăng nhập thất bại.'; err.style.display='block';
    }
  }catch(e){err.textContent='Không kết nối được BridgeServer.';err.style.display='block';}
}
function staffSessionReady(mustChange){
  applyStaffUi();
  if(mustChange){admOpenChangePassword(true);}else{loadInitialStaffData();}
}
async function doStaffLogout(){
  try{await authFetch('/api/auth/admin-logout',{method:'POST'});}catch(e){}
  staffToken=''; staffProfile=null;
  try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}
  applyStaffUi();
}
function switchTab(name){
  const valid=['home','cards','manage','issue','audit','chip','eeprom','jcide','sqlite','kiosk','attendance','bank','fees','staff','database'];
  const allowed=staffProfile?getAllowedTabs(staffProfile.role):['cards'];
  const target=(valid.includes(name)&&allowed.includes(name))?name:(allowed.find(t=>valid.includes(t))||'cards');
  valid.forEach(t=>{
    const p=document.getElementById('tab-'+t); const b=document.getElementById('tab-btn-'+t);
    if(p) p.classList.toggle('active',t===target);
    if(b) b.classList.toggle('active',t===target);
  });
  const tbtn=document.getElementById('tab-btn-'+target); const grp=tbtn&&tbtn.closest('.nav-group');
  if(tbtn){document.getElementById('pageTitle').textContent=tbtn.querySelector('span').textContent; document.getElementById('pageCrumb').textContent=grp?grp.dataset.label:'';}
  const gl=grp?grp.dataset.label:''; document.querySelectorAll('.subnav .nav-group').forEach(g=>g.classList.toggle('cur',g===grp)); document.querySelectorAll('.nav-top').forEach(b=>b.classList.toggle('active',!!gl&&b.dataset.group===gl)); document.body.classList.toggle('has-subnav',!!grp);
  document.body.classList.toggle('on-home',target==='home'); const ae=document.activeElement; if(ae&&ae.closest&&ae.closest('.side')) ae.blur();
  try{localStorage.setItem('smartid_pc_tab_v2',target);}catch(e){}
  if(target==='sqlite'&&staffToken) refreshDbExplorer(true);
  if(target==='eeprom'&&staffToken) loadChipDump(false);
  if(target==='manage'&&staffToken) admLoadCards();
  if(target==='issue'&&staffToken) admInitIssueForm();
  if(target==='audit'&&staffToken) admLoadAudit();
  if(target==='bank'&&staffToken) admLoadBank();
  if(target==='fees'&&staffToken) admLoadFees();
  if(target==='staff'&&staffToken) admLoadStaff();
}
async function loadCourses(){
  if(!staffProfile||!getAllowedTabs(staffProfile.role).includes('attendance'))return;
  try{
    const r=await authFetch('/api/courses'); const list=await r.json();
    const sel=document.getElementById('attCourseSelect'); sel.innerHTML=(list||[]).length?'':"<option value=''>Bạn chưa được phân công học phần nào</option>";
    (list||[]).forEach(c=>{
      const o=document.createElement('option'); o.value=c.courseCode;
      o.textContent=`${c.courseCode} - ${c.courseName} (${c.room} • ${c.enrolledCount} SV)`;
      sel.appendChild(o);
    });
  }catch(e){}
}
async function openAttSession(){
  const courseCode=document.getElementById('attCourseSelect').value;
  const durationMinutes=parseInt(document.getElementById('attDurationSelect').value,10)||15;
  const rotationSeconds=parseInt(document.getElementById('attRotationSelect').value,10)||20;
  const r=await authFetch('/api/attendance/sessions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({courseCode,durationMinutes,rotationSeconds})});
  const d=await r.json();
  if(!d.opened){alert(d.message||'Không mở được phiên điểm danh');return;}
  lastRenderedSlot=-1; lastRenderedSid=-1;
  await refreshSessions();
}
async function closeAttSession(){
  if(!activeSession)return;
  await authFetch('/api/attendance/sessions/close',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sessionId:activeSession.sessionId})});
  activeSession=null; closeFullscreenProjector(); await refreshSessions();
}
function formatOtp(code){if(!code||code.length!==6)return code||'------';return code.slice(0,3)+' '+code.slice(3);}
function fmtTimeSec(ts){if(!ts)return '-';const dt=new Date(ts*1000);return dt.toLocaleTimeString('vi-VN',{hour12:false});}
function methodLabel(m){if(m==='QR_SCAN')return 'QR Camera';if(m==='OTP_CODE')return 'Mã 6 số';if(m==='CARD_READER')return 'Đầu đọc thẻ';if(m==='CARD_TAP')return 'Áp thẻ';return m||'-';}
async function refreshSessions(){
  if(!staffToken||!staffProfile)return;
  if(!getAllowedTabs(staffProfile.role).includes('attendance'))return;
  try{
    const r=await authFetch('/api/attendance/sessions'); if(!r.ok)return; const d=await r.json();
    if(d.serverNowSec){serverClockOffsetSec=d.serverNowSec-Math.floor(Date.now()/1000);}
    const open=(d.sessions||[]).find(s=>s.status==='OPEN'&&s.remainingSec>0);
    activeSession=open||null;
    renderProjectorState();
    if(activeSession){await refreshRoster(activeSession.sessionId);}
  }catch(e){}
}
async function loadProtectedSessionQr(sessionId, slot){
  try{
    const r=await authFetch(`/api/attendance/session-qr?sessionId=${sessionId}&slot=${slot}&t=${Date.now()}`);
    if(!r.ok) return;
    const svgText=await r.text();
    const dataUrl='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svgText);
    document.getElementById('projectorQrImg').src=dataUrl;
    document.getElementById('fsQrImg').src=dataUrl;
  }catch(e){}
}
function renderProjectorState(){
  const box=document.getElementById('projectorBox'); const none=document.getElementById('noSessionBanner');
  const btnClose=document.getElementById('btnCloseSession'); const btnFs=document.getElementById('btnFullscreenProj');
  const badgeAtt=document.getElementById('tabBadgeAtt');
  if(!activeSession){
    box.style.display='none'; none.style.display='block'; btnClose.style.display='none'; btnFs.style.display='none';
    badgeAtt.style.display='none'; return;
  }
  box.style.display='grid'; none.style.display='none'; btnClose.style.display='inline-block'; btnFs.style.display='inline-block';
  badgeAtt.style.display='inline-block'; badgeAtt.className='tab-badge green';
  const title=`${activeSession.courseCode} - ${activeSession.courseName}`;
  const meta=`${activeSession.room} • ${activeSession.lecturerName} • Phiên #${activeSession.sessionId}`;
  document.getElementById('projCourseTitle').textContent=title;
  document.getElementById('projCourseMeta').textContent=meta;
  document.getElementById('fsCourseTitle').textContent=title;
  document.getElementById('fsCourseMeta').textContent=meta;
  document.getElementById('projOtpCode').textContent=formatOtp(activeSession.otpCode);
  document.getElementById('fsOtpCode').textContent=formatOtp(activeSession.otpCode);
  const cntTxt=`Đã điểm danh: ${activeSession.checkedInCount} / ${activeSession.enrolledCount} sinh viên`;
  document.getElementById('projCountText').textContent=cntTxt;
  document.getElementById('fsCountText').textContent=cntTxt;
  if(lastRenderedSid!==activeSession.sessionId||lastRenderedSlot!==activeSession.timeSlot){
    lastRenderedSid=activeSession.sessionId; lastRenderedSlot=activeSession.timeSlot;
    loadProtectedSessionQr(activeSession.sessionId, activeSession.timeSlot);
  }
  tickAttendanceCountdowns();
}
function tickAttendanceCountdowns(){
  if(!activeSession)return;
  const nowSec=Math.floor(Date.now()/1000)+serverClockOffsetSec;
  const sessRem=Math.max(0,activeSession.expiresAt-nowSec);
  const mins=Math.floor(sessRem/60); const secs=sessRem%60;
  document.getElementById('projSessionRemaining').textContent=`Phiên còn lại: ${String(mins).padStart(2,'0')}:${String(secs).padStart(2,'0')}`;
  const rot=Math.max(10,activeSession.rotationSeconds||20);
  const curSlot=Math.floor(nowSec/rot);
  const slotRem=rot-(nowSec%rot);
  const pct=Math.max(0,Math.min(100,(slotRem*100)/rot));
  document.getElementById('projQrBar').style.width=pct+'%';
  document.getElementById('fsQrBar').style.width=pct+'%';
  const txt=`Đổi mã QR sau ${slotRem}s (Chu kỳ ${rot}s)`;
  document.getElementById('projQrCountdown').textContent=txt;
  document.getElementById('fsQrCountdown').textContent=txt;
  if(curSlot!==activeSession.timeSlot||sessRem===0){refreshSessions();}
}
async function refreshRoster(sessionId){
  if(!staffToken)return;
  try{
    const r=await authFetch('/api/attendance/sessions/roster?sessionId='+sessionId);
    if(!r.ok)return;
    const rows=await r.json(); const tb=document.getElementById('projRosterBody'); tb.innerHTML='';
    let checked=0;
    (rows||[]).forEach(item=>{
      if(item.checkedIn) checked++;
      const tr=document.createElement('tr');
      tr.innerHTML=`<td><b>${escHtml(item.studentId)}</b></td><td>${escHtml(item.fullName)}</td><td>${escHtml(item.className)}</td><td>${item.checkedIn?'<span class="pill-ok">Có mặt</span>':'<span class="pill-wait">Chờ điểm danh</span>'}</td><td>${item.checkedIn?methodLabel(item.checkinMethod):'-'}</td><td>${item.checkedIn?fmtTimeSec(item.timestampSeconds):'-'}</td><td>${item.checkedIn?(item.verifiedByServer?'<span class="pill-ok">Hợp lệ</span>':'<span class="pill-warn">Lỗi</span>'):'-'}</td>`;
      tb.appendChild(tr);
    });
    const cntTxt=`Đã điểm danh: ${checked} / ${(rows||[]).length} sinh viên`;
    document.getElementById('projCountText').textContent=cntTxt;
    document.getElementById('fsCountText').textContent=cntTxt;
  }catch(e){}
}
function openFullscreenProjector(){if(activeSession)document.getElementById('fsProjectorModal').style.display='flex';}
function closeFullscreenProjector(){document.getElementById('fsProjectorModal').style.display='none';}
function updateTopPill(studentId, fullName, locked, cardPresent){
  const pill=document.getElementById('topActiveCardBadge');
  if(!studentId){pill.className='top-pill none';pill.textContent=cardPresent?'Thẻ trên đầu đọc chưa được cấp':'Chưa có thẻ trên đầu đọc';return;}
  pill.className='top-pill'+(locked?' locked':'');
  pill.textContent='Trên đầu đọc: '+studentId+(fullName?(' • '+fullName):'')+(locked?' (đã khóa)':'');
}
function writeBlankCardByIndex(idx){
  const c=cachedCards[idx]; if(!c||!blankChip)return;
  writeBlankCard(c);
}
function deleteCardByIndex(idx){
  const c=cachedCards[idx]; if(!c)return;
  deleteCard(c.studentId);
}
function statusPillHtml(c){
  const st=(c.cardStatus||(c.cardLocked?'PIN_LOCKED':'ACTIVE')).toUpperCase();
  if(st==='REVOKED') return '<span class="pill-warn">Đã thu hồi</span>';
  if(st==='EXPIRED') return '<span class="pill-wait">Hết hạn</span>';
  if(st==='PIN_LOCKED'||c.cardLocked) return '<span class="pill-warn">Khóa PIN</span>';
  return '<span class="pill-ok">Hoạt động</span>';
}
async function refreshDb(){
  if(!staffToken||!staffProfile)return;
  if(staffProfile.role!=='ADMIN'){
    refreshDbExplorer(false);
    try{const s=await (await fetch('/api/status')).json(); updateTopPill(s.activeStudentId, String(s.activeStudentInfo||'').split('|')[1]||'', false, s.cardPresent);}catch(e){}
    return;
  }
  const r=await authFetch('/api/db-summary');
  if(!r.ok)return;
  const d=await r.json();
  cachedCards=d.cards||[];
  blankChip=d.physicalReader&&!d.activeStudentId&&staffProfile.role==='ADMIN';
  document.getElementById('stCards').textContent=d.totalCards+' thẻ';
  document.getElementById('stAtt').textContent=d.totalAttendance+' lượt';
  document.getElementById('stBooks').textContent=d.borrowedBooks+' cuốn';
  document.getElementById('stAudit').textContent=d.totalAuditLogs+' bản ghi';
  document.getElementById('tabBadgeDb').textContent=d.totalCards;
  const activeCard=cachedCards.find(c=>c.studentId===d.activeStudentId);
  updateTopPill(d.activeStudentId, activeCard?activeCard.fullName:'', activeCard?!!activeCard.cardLocked:false, d.cardPresent);
  renderCardsShowcase(d.activeStudentId); renderHome(d);
  const tb=document.getElementById('cardsTableBody'); tb.innerHTML='';
  const canMutate=!!staffProfile&&staffProfile.role==='ADMIN';
  cachedCards.forEach((c,idx)=>{
    const tr=document.createElement('tr');
    const isRevoked=(c.cardStatus==='REVOKED');
    const revBtn=(canMutate&&!isRevoked)?`<button class='btn-danger btn-sm' onclick='deleteCardByIndex(${idx})'>Thu hồi</button>`:'';
    tr.innerHTML=`<td class='nw'><b>${escHtml(c.studentId)}</b><div class='cell-sub'>${escHtml(c.cardSerial||'-')}</div></td><td class='nw'>${escHtml(c.fullName)}</td><td class='nw'>${escHtml(c.dob)}</td><td class='nw'>${escHtml(c.className)}</td><td class='dept'>${escHtml(c.department)}</td><td class='num'>${(c.walletBalance??0).toLocaleString('vi-VN')} đ</td><td class='num'>${c.trainingScore}</td><td class='num'>${c.attendanceCount}</td><td>${statusPillHtml(c)}</td><td class='nw'>${blankChip?`<button class='btn-soft btn-sm' onclick='writeBlankCardByIndex(${idx})'>Ghi thẻ</button> `:''}${revBtn}</td>`;
    tb.appendChild(tr);
  });
}
async function writeBlankCard(c){
  switchTab('manage'); await admOpenCard(c.studentId); if(admDetail&&admDetail.card&&admDetail.card.studentId===c.studentId)admShowReissue();
}
async function refreshLibraryKiosk(){
  if(!staffToken||!staffProfile)return;
  if(!getAllowedTabs(staffProfile.role).includes('kiosk'))return;
  try{
    const r=await authFetch('/api/library/status');
    if(!r.ok)return;
    const d=await r.json();
    const books=d.books||[];
    const activeId=d.activeStudentId||'';
    const myCount=books.filter(b=>b.borrowed&&b.studentId===activeId).length;
    document.getElementById('tabBadgeKiosk').textContent=`${myCount}/5`;
    const lockBadge=d.cardLocked?'<span class="pill-warn">Thẻ đang khóa</span>':'<span class="pill-ok">Sẵn sàng</span>';
    document.getElementById('kioskCardStatus').innerHTML=`Đang mượn <b>${myCount}/5 cuốn</b> &nbsp;${activeId?lockBadge:'<span class="pill-wait">'+(d.cardPresent?'Thẻ chưa được cấp':'Chưa có thẻ')+'</span>'}`;
    document.getElementById('kioskReaderMeta').textContent=`Đầu đọc: ${d.reader||'-'}`;
    window.kioskBooks={}; books.forEach(b=>{window.kioskBooks[b.bookCode]=b;});
    const titles={};
    books.forEach(b=>{const k=b.bookTitle+'|'+b.author;const t=titles[k]||(titles[k]={total:0,free:0});t.total++;if(!b.borrowed&&!b.heldRequestId)t.free++;});
    refreshKioskRequests();
    const tb=document.getElementById('kioskBooksBody'); tb.innerHTML='';
    books.forEach(b=>{
      const hex='0x'+b.bookCode.toString(16).toUpperCase().padStart(4,'0');
      const isMine=b.borrowed&&b.studentId===activeId;
      let statusHtml='<span class="pill-ok">Có sẵn</span>';
      let actionHtml=`<button class='btn-primary btn-sm' onclick="kioskTransact('BORROW',${b.bookCode})">Mượn</button>`;
      if(!b.borrowed&&b.heldRequestId){
        statusHtml=`<span class="pill-wait">Giữ cho yêu cầu #${b.heldRequestId}${b.heldBy?' ('+escHtml(b.heldBy)+')':''}</span>`;
        actionHtml='<span class="cell-sub">Duyệt ở mục Yêu cầu mượn</span>';
      }else if(isMine){
        statusHtml='<span class="pill-info">Đang mượn</span>';
        actionHtml=`<button class='btn-soft btn-sm' onclick="kioskTransact('RETURN',${b.bookCode})">Trả</button>`;
      }else if(b.borrowed){
        statusHtml=`<span class="pill-wait">${escHtml(b.studentId||'SV khác')} đang mượn</span>`;
        actionHtml=`<button class='btn-soft btn-sm' onclick="kioskTransact('RETURN',${b.bookCode})">Trả</button>`;
      }
      const rsaCell=(b.borrowed&&b.rsaSignatureHex)?(b.verifiedByServer?'<span class="pill-ok">Hợp lệ</span>':'<span class="pill-wait">Đã ký chip</span>'):'-';
      const tr=document.createElement('tr');
      const t=titles[b.bookTitle+'|'+b.author]||{total:1,free:0};
      const copies=`Còn ${t.free}/${t.total} bản`;
      tr.innerHTML=`<td><span class='code-pill'>${hex}</span></td><td><b>${escHtml(b.bookTitle)}</b><div class='cell-sub'>${escHtml(b.author)} · ${copies} <button class='btn-soft btn-sm' title='Thêm một bản của sách này' onclick='kioskAddCopy(${b.bookCode})'>+1 bản</button></div></td><td>${statusHtml}</td><td>${rsaCell}</td><td style='white-space:nowrap;'>${actionHtml}</td>`;
      tb.appendChild(tr);
    });
  }catch(e){}
}
const LIB_REQ_STATUS={PENDING:['pill-wait','Chờ duyệt'],APPROVED:['pill-ok','Đã cho mượn'],REJECTED:['pill-warn','Đã từ chối'],CANCELLED:['pill-info','SV đã huỷ'],EXPIRED:['pill-info','Hết hạn giữ']};
const LIB_RET_STATUS={PENDING:['pill-wait','Chờ nhận trả'],APPROVED:['pill-ok','Đã nhận trả'],EXPIRED:['pill-info','Hết hạn']};
async function refreshKioskRequests(){
  const tb=document.getElementById('kioskRequestsBody'); if(!tb)return;
  try{
    const r=await authFetch('/api/library/requests'); if(!r.ok)return;
    const list=await r.json();
    window.kioskRequests={}; list.forEach(q=>{window.kioskRequests[q.requestId]=q;});
    if(!list.length){tb.innerHTML="<tr><td colspan='5' class='cell-sub'>Chưa có yêu cầu mượn nào.</td></tr>";return;}
    tb.innerHTML=list.map(q=>{
      const ret=q.kind==='RETURN';
      const st=(ret&&LIB_RET_STATUS[q.status])||LIB_REQ_STATUS[q.status]||['pill-info',q.status];
      const kindPill=ret?"<span class='pill-warn'>Trả sách</span>":"<span class='pill-info'>Mượn sách</span>";
      const books=kindPill+(q.items||[]).map(i=>`<div>${escHtml(i.bookTitle)} <span class='cell-sub'>0x${i.bookCode.toString(16).toUpperCase().padStart(4,'0')}${i.status==='RELEASED'&&q.status==='APPROVED'?(ret?' · chưa trả':' · chưa mượn'):''}</span></div>`).join('');
      const until=q.status==='PENDING'?`<div class='cell-sub'>${ret?'Hiệu lực tới':'Giữ tới'} ${new Date(q.expiresAt*1000).toLocaleTimeString('vi-VN',{hour:'2-digit',minute:'2-digit'})}</div>`:(q.note?`<div class='cell-sub'>${escHtml(q.note)}</div>`:'');
      const act=q.status!=='PENDING'?'':(ret?`<button class='btn-primary btn-sm' onclick='kioskApprove(${q.requestId})'>Nhận sách trả</button> <button class='btn-danger btn-sm' onclick='kioskReject(${q.requestId})'>Từ chối</button>`:`<button class='btn-primary btn-sm' onclick='kioskApprove(${q.requestId})'>Duyệt</button> <button class='btn-danger btn-sm' onclick='kioskReject(${q.requestId})'>Từ chối</button>`);
      return `<tr><td><span class='code-pill'>#${q.requestId}</span></td><td><b>${escHtml(q.studentId)}</b><div class='cell-sub'>${escHtml(q.fullName||'')}</div></td><td>${books}</td><td><span class='${st[0]}'>${st[1]}</span>${until}</td><td style='white-space:nowrap;'>${act}</td></tr>`;
    }).join('');
  }catch(e){}
}
function kioskApprove(id){
  const q=(window.kioskRequests||{})[id]; if(!q)return;
  kioskTapError('');
  const isRet=q.kind==='RETURN';
  kioskStartTap({action:'APPROVE',isReturn:isRet,requestId:id,purpose:`${isRet?'Nhận sách trả':'Duyệt yêu cầu'} #${id} của ${q.studentId} (${(q.items||[]).length} cuốn)`});
}
async function kioskReject(id){
  const reason=prompt('Lý do từ chối yêu cầu #'+id+' (sinh viên sẽ thấy):','');
  if(reason===null)return;
  const r=await authFetch('/api/library/requests/reject',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:id,reason})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)alert(d.message||'Không từ chối được yêu cầu.');
  refreshLibraryKiosk();
}
async function kioskAddCopy(code){
  if(!confirm('Thêm một bản mới của sách này vào thư viện?'))return;
  const r=await authFetch('/api/library/copies',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({bookCode:code})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)alert(d.message||'Không thêm được bản sách.');
  refreshLibraryKiosk(); refreshDb();
}
let kioskPending=null;
function kioskTapShow(title,sub){
  document.getElementById('kioskTapTitle').textContent=title;
  document.getElementById('kioskTapSub').textContent=sub;
  document.getElementById('kioskTapIco').classList.add('waiting');
  document.getElementById('kioskTapModal').style.display='flex';
}
function kioskTapError(text){document.getElementById('kioskTapErr').textContent=text||'';}
async function kioskTransact(action,bookCode){
  if(kioskPending)return;
  const b=(window.kioskBooks||{})[bookCode];
  const purpose=(action==='BORROW'?'Mượn sách: ':'Trả sách: ')+(b?b.bookTitle:('mã '+bookCode));
  kioskStartTap({action,bookCode,purpose});
}
async function kioskStartTap(p){
  if(kioskPending)return;
  const purpose=p.purpose;
  p.stage='WAIT'; p.since=0; p.timer=null; p.deadline=Date.now()+110000;
  kioskPending=p;
  kioskTapError('');
  kioskTapShow('Mời đặt thẻ lên đầu đọc',purpose+' · Đặt thẻ sinh viên lên đầu đọc ở quầy (Ví thẻ ảo: kéo thẻ vào ô Đầu đọc quầy thư viện).');
  try{
    const r=await authFetch('/api/card-wait',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:'COUNTER',action:'START',purpose})});
    const d=await r.json();
    if(!r.ok){kioskTapError(d.message||'Không bắt đầu chờ thẻ được.');p.stage='ERROR';return;}
    p.since=d.tapEventId||0;
  }catch(e){kioskTapError('Lỗi kết nối: '+e);p.stage='ERROR';return;}
  kioskPollTap(p);
}
async function kioskPollTap(p){
  if(p!==kioskPending||p.stage!=='WAIT')return;
  if(Date.now()>p.deadline){p.stage='TIMEOUT';kioskTapError('Hết thời gian chờ thẻ. Bấm Huỷ rồi thử lại.');return;}
  try{
    const r=await authFetch('/api/library/status');
    if(r.ok){
      const d=await r.json();
      const fresh=d.cardSlot==='COUNTER'&&d.tapEventId>p.since;
      const physical=d.cardSlot==='PHYSICAL'&&d.cardPresent;
      if((fresh||physical)&&p===kioskPending&&p.stage==='WAIT'){
        const sid=d.activeStudentId||'';
        p.stage='SUBMIT';
        kioskTapShow(sid?('Thẻ '+sid):'Đã nhận thẻ',p.purpose+' · Thẻ đang ký giao dịch '+((p.action==='RETURN'||p.isReturn)?'trả sách':'mượn sách')+'...');
        kioskTapSubmit();
        return;
      }
    }
  }catch(e){}
  p.timer=setTimeout(()=>kioskPollTap(p),700);
}
async function kioskTapSubmit(){
  const p=kioskPending; if(!p||p.stage!=='SUBMIT')return;
  p.stage='SENDING'; kioskTapError('');
  const banner=document.getElementById('kioskResultBanner');
  const logEl=document.getElementById('kioskApduLog');
  logEl.textContent='Đang gửi chuỗi lệnh APDU qua đầu đọc tới SmartCampusApplet...';
  try{
    const r=p.action==='APPROVE'
      ?await authFetch('/api/library/requests/approve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({requestId:p.requestId})})
      :await authFetch('/api/library/kiosk-transact',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:p.action,bookCode:p.bookCode})});
    const d=await r.json();
    const traceText=(d.apduTrace&&d.apduTrace.length)?d.apduTrace.join('\n'):(d.message||'');
    logEl.textContent=traceText;
    banner.className='kiosk-banner '+(d.success?'ok':'err');
    if(d.success){
      const codes=(d.chipBorrowedCodes||[]).join(', ')||'Trống';
      banner.textContent=`✓ ${d.message} | SW=${d.swHex} | EEPROM thẻ: ${d.chipBorrowedCount}/5 cuốn (${codes})`;
    }else{
      banner.textContent=`✗ ${d.message||'Giao dịch thất bại'}`;
    }
    kioskTapClose();
    refreshLibraryKiosk();
    refreshDb();
  }catch(err){
    banner.className='kiosk-banner err';
    banner.textContent='✗ Lỗi kết nối đầu đọc: '+err;
    kioskTapClose();
  }
}
function kioskTapClose(){
  const p=kioskPending; kioskPending=null;
  if(p&&p.timer)clearTimeout(p.timer);
  document.getElementById('kioskTapModal').style.display='none';
  authFetch('/api/card-wait',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:'COUNTER',action:'DONE'})}).catch(()=>{});
}
async function deleteCard(id){
  switchTab('manage'); await admOpenCard(id); if(admDetail&&admDetail.card&&admDetail.card.studentId===id)admShowRevoke();
}
function uploadCustomScr(input){
  if(!input.files||!input.files[0])return;
  document.getElementById('scrFileName').textContent=input.files[0].name;
  const reader=new FileReader();
  reader.onload=async(e)=>{
    const text=e.target.result;
    const r=await authFetch('/api/load-scr',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scriptContent:text})});
    const d=await r.json();
    if(!r.ok){document.getElementById('logBox').textContent='✗ '+(d.message||'Không có quyền nạp .scr');return;}
    document.getElementById('logBox').textContent='✓ Đã nạp file .scr và cập nhật SQLite:\nSinh viên: '+d.activeStudentInfo+'\n\n'+d.logs.join('\n');
    refreshDb();
  };
  reader.readAsText(input.files[0],'UTF-8');
}
function loadInitialStaffData(){
  loadCourses(); refreshSessions(); refreshDb(); refreshLibraryKiosk(); pollApduMonitor();
}
function swBadgeClass(sw){
  if(sw==='9000') return 'apdu-sw-ok';
  if(sw&&sw.startsWith('63')) return 'apdu-sw-warn';
  return 'apdu-sw-err';
}
function setApduPopupOpen(open){
  apduPopupOpen=!!open;
  const modal=document.getElementById('tab-monitor');
  if(modal) modal.classList.toggle('open',apduPopupOpen);
  const btn=document.getElementById('tab-btn-monitor');
  if(btn) btn.classList.toggle('active',apduPopupOpen);
  const fab=document.getElementById('apduFloatingFab');
  if(fab){
    const canMonitor=!!(staffToken&&staffProfile&&getAllowedTabs(staffProfile.role).includes('monitor'));
    fab.style.display=(canMonitor&&!apduPopupOpen)?'inline-flex':'none';
  }
  if(apduPopupOpen) renderApduEntries();
}
function toggleApduPopup(){setApduPopupOpen(!apduPopupOpen);}
function renderApduEntries(){
  const box=document.getElementById('apduStreamBox'); if(!box)return;
  const filter=(document.getElementById('apduFilterSelect')?.value)||'ALL';
  const list=filter==='ALL'?apduEntries:apduEntries.filter(e=>e.category===filter);
  document.getElementById('apduCountInfo').textContent=`${list.length} / ${apduEntries.length} gói APDU`;
  const tb=document.getElementById('tabBadgeApdu'); if(tb) tb.textContent=String(apduEntries.length);
  const fb=document.getElementById('fabBadgeApdu'); if(fb) fb.textContent=String(apduEntries.length);
  if(!list.length){box.innerHTML='<div style="color:#64748b;">Chưa có gói APDU nào khớp bộ lọc. Hãy thao tác trên điện thoại hoặc bấm Kiểm chứng nhanh...</div>';return;}
  const html=list.slice().reverse().map(e=>{
    const t=new Date(e.tsMs).toLocaleTimeString('vi-VN',{hour12:false});
    const srcCls=e.source==='PHONE'?'apdu-src-phone':'apdu-src-pc';
    const respShow=e.respDataHex?(e.respDataHex+' ('+e.respDataLen+'B)'):'<empty>';
    const cmdMean=e.cmdMeaning||e.label||'';
    const respMean=e.respMeaning||e.swMeaning||'';
    const swMean=e.swMeaning?(' • '+e.swMeaning):'';
    return `<div class='apdu-row'>
      <div class='apdu-row-head'>
        <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>
          <span style='color:#64748b;font-weight:700;'>#${e.seq}</span>
          <span style='color:#64748b;'>${escHtml(t)}</span>
          <span class='apdu-tag ${srcCls}'>${escHtml(e.source)}</span>
          <span style='font-weight:600;'>${escHtml(e.label)}</span>
        </div>
        <div style='display:flex;gap:6px;align-items:center;flex-wrap:wrap;'>
          <span class='apdu-tag ${swBadgeClass(e.sw)}' title='${escHtml(e.swMeaning||'')}'>SW=${escHtml(e.sw)}${escHtml(swMean)}</span>
          <span style='color:#64748b;font-size:11px;'>${e.timeMs} ms</span>
        </div>
      </div>
      <div class='apdu-body-grid'>
        <div class='apdu-col-hex'>
          <div class='apdu-col-lbl'>Bản mã Hex</div>
          <div class='apdu-hex'><span style='color:#1d4ed8;font-weight:700;'>&gt;&gt;</span> ${escHtml(e.cmdHex)}</div>
          <div class='apdu-hex'><span style='color:#047857;font-weight:700;'>&lt;&lt;</span> ${escHtml(respShow)}</div>
        </div>
        <div class='apdu-col-meaning'>
          <div class='apdu-col-lbl'>Bản rõ &amp; Ý nghĩa</div>
          <div class='apdu-meaning-line'><b style='color:#1d4ed8;'>Gửi:</b> ${escHtml(cmdMean)}</div>
          <div class='apdu-meaning-line'><b style='color:#047857;'>Nhận:</b> ${escHtml(respMean)}</div>
        </div>
      </div>
    </div>`;
  }).join('');
  box.innerHTML=html;
}
async function pollApduMonitor(){
  if(!staffToken||!staffProfile||staffProfile.role!=='DEV'||apduPaused)return;
  try{
    const r=await authFetch('/api/apdu/logs?since='+lastApduSeq);
    if(!r.ok)return;
    const d=await r.json();
    const meta=document.getElementById('apduMonitorMeta');
    if(meta)meta.textContent=`Đầu đọc: ${d.reader||'-'} • Thẻ: ${d.activeStudentId||'-'}`;
    if(Array.isArray(d.entries)&&d.entries.length>0){
      d.entries.forEach(item=>{apduEntries.push(item);});
      if(apduEntries.length>200) apduEntries=apduEntries.slice(apduEntries.length-200);
      lastApduSeq=d.lastSeq||lastApduSeq;
      renderApduEntries();
    }
  }catch(e){}
}
function toggleApduPause(){
  apduPaused=!apduPaused;
  const btn=document.getElementById('btnToggleApduPause');
  if(btn) btn.textContent=apduPaused?'Tiếp tục':'Tạm dừng';
}
async function clearApduMonitor(){
  try{await authFetch('/api/apdu/logs/clear',{method:'POST'});}catch(e){}
  apduEntries=[]; lastApduSeq=0; renderApduEntries();
}
async function inspectChip(action){
  const box=document.getElementById('inspectResultBox');
  box.style.display='block';
  box.textContent='Đang gửi lệnh kiểm chứng trực tiếp xuống thẻ...';
  try{
    const r=await authFetch('/api/apdu/inspect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action})});
    const d=await r.json();
    if(action==='AES_RAW'){
      if(d.ok){
        let diff='';
        if(lastAesCipherHex){diff=(lastAesCipherHex!==d.cipherHex)?'\n[SO SÁNH] ✓ BẢN MÃ AES ĐÃ THAY ĐỔI HOÀN TOÀN SO VỚI LẦN ĐỌC TRƯỚC!':'\n[SO SÁNH] Bản mã giống lần đọc trước (chưa đổi PIN/hồ sơ).';}
        lastAesCipherHex=d.cipherHex;
        box.innerHTML=`<span style='color:#047857;font-weight:700;'>✓ Đọc bản mã AES-128 CBC từ EEPROM (80 21 01) thành công (SW=${escHtml(d.sw)} • ${d.cipherLen} byte)</span><br>Thẻ: <b>${escHtml(d.activeStudentId)}</b> • Đầu đọc: ${escHtml(d.reader)}<br>Ciphertext Hex: <span style='color:#334155;'>${escHtml(d.cipherHex)}</span>${diff?('<br><span style="color:#1d4ed8;font-weight:700;">'+escHtml(diff.trim())+'</span>'):''}`;
      }else{
        box.innerHTML=d.sw==='6982'?`<span style='color:#b91c1c;font-weight:700;'>✗ Thẻ chỉ trả bản mã AES trong phiên PIN (SW=6982). Hãy dùng Dump chip kèm PIN.</span>`:`<span style='color:#b91c1c;font-weight:700;'>✗ Không đọc được bản mã AES (SW=${escHtml(d.sw)})</span>`;
      }
    }else if(action==='RSA_CAMPUS'||action==='RSA_WALLET'){
      const title=action==='RSA_WALLET'?'BankWalletApplet (...07 01)':'SmartCampusApplet (...06 01)';
      if(d.ok){
        box.innerHTML=`<span style='color:#047857;font-weight:700;'>✓ Public Key RSA-1024 — ${escHtml(title)} (SW=${escHtml(d.sw)})</span><br>Modulus N (${d.modulusLen}B): <span style='color:#334155;'>${escHtml(d.modulusHex)}</span><br>Exponent E: <span style='color:#1d4ed8;'>${escHtml(d.exponentHex)}</span>`;
      }else{
        box.innerHTML=`<span style='color:#b91c1c;font-weight:700;'>✗ Không đọc được Public Key RSA (${escHtml(title)}, SW=${escHtml(d.sw)})</span>`;
      }
    }
    pollApduMonitor();
  }catch(err){box.textContent='Lỗi kết nối BridgeServer: '+err;}
}

function formatBytes(b){if(!b||b<1024)return (b||0)+' B';if(b<1048576)return (b/1024).toFixed(1)+' KB';return (b/1048576).toFixed(2)+' MB';}
function switchDbSubTab(tab){
  dbSubTab=tab;
  document.getElementById('dbViewData').style.display=(tab==='data')?'block':'none';
  document.getElementById('dbViewSchema').style.display=(tab==='schema')?'block':'none';
  document.getElementById('dbViewSql').style.display=(tab==='sql')?'block':'none';
  document.getElementById('dbSubBtnData').classList.toggle('active',tab==='data');
  document.getElementById('dbSubBtnSchema').classList.toggle('active',tab==='schema');
  document.getElementById('dbSubBtnSql').classList.toggle('active',tab==='sql');
}
function renderDbTableList(){
  const box=document.getElementById('dbTableList'); if(!box)return;
  box.innerHTML='';
  const chips=document.getElementById('dbSqlPresetChips');
  if(chips) chips.innerHTML='';
  dbExplorerTables.forEach(t=>{
    const b=document.createElement('button');
    b.className='db-table-item'+(t.name===dbActiveTable?' active':'');
    b.onclick=()=>selectDbTable(t.name);
    b.innerHTML=`<span style='overflow:hidden;text-overflow:ellipsis;white-space:nowrap;'>${escHtml(t.name)}</span><span class='db-table-cnt'>${t.rowCount}</span>`;
    box.appendChild(b);
    if(chips){
      const c=document.createElement('button'); c.className='db-chip'; c.textContent=t.name;
      c.onclick=()=>{document.getElementById('dbSqlInput').value='SELECT * FROM "'+t.name+'" LIMIT 50;';runReadOnlySql();};
      chips.appendChild(c);
    }
  });
}
async function refreshDbExplorer(reloadActive){
  if(!staffToken||!staffProfile||staffProfile.role!=='DEV')return;
  try{
    const r=await authFetch('/api/db/tables');
    if(!r.ok)return;
    const d=await r.json();
    dbExplorerTables=d.tables||[];
    const meta=document.getElementById('dbExplorerMeta');
    if(meta) meta.textContent=`Tệp: ${d.dbPath||'smartcard.db'} • Dung lượng: ${formatBytes(d.fileSizeBytes)} • ${dbExplorerTables.length} bảng`;
    const names=dbExplorerTables.map(t=>t.name);
    let needLoad=!!reloadActive;
    if(!dbActiveTable||!names.includes(dbActiveTable)){
      dbActiveTable=names.includes('cards')?'cards':(names[0]||'');
      dbTableOffset=0; needLoad=true;
    }
    renderDbTableList();
    if(needLoad&&dbActiveTable) loadDbTableData();
  }catch(e){}
}
function selectDbTable(name){
  dbActiveTable=name; dbTableOffset=0;
  const inp=document.getElementById('dbSearchInput'); if(inp)inp.value='';
  renderDbTableList();
  loadDbTableData();
}
function applyDbSearch(){dbTableOffset=0; loadDbTableData();}
function clearDbSearch(){const inp=document.getElementById('dbSearchInput');if(inp)inp.value='';dbTableOffset=0;loadDbTableData();}
function pageDbTable(dir){
  const next=dbTableOffset+(dir*dbTableLimit);
  if(next<0||next>=dbTableTotalRows)return;
  dbTableOffset=next; loadDbTableData();
}
function renderExplorerGrid(headId,bodyId,cols,rows,sourceKey){
  const hd=document.getElementById(headId); const bd=document.getElementById(bodyId);
  if(!hd||!bd)return;
  hd.innerHTML=''; bd.innerHTML='';
  if(!cols||!cols.length){bd.innerHTML='<tr><td style="color:#64748b;">Không có cột nào.</td></tr>';return;}
  const htr=document.createElement('tr');
  cols.forEach(c=>{const th=document.createElement('th');th.textContent=c;htr.appendChild(th);});
  hd.appendChild(htr);
  if(!rows||!rows.length){
    bd.innerHTML=`<tr><td colspan='${cols.length}' style='text-align:center;color:#64748b;padding:20px;'>Không có dữ liệu phù hợp.</td></tr>`;
    return;
  }
  rows.forEach((row,rIdx)=>{
    const tr=document.createElement('tr');
    cols.forEach((colName,cIdx)=>{
      const td=document.createElement('td');
      const val=row[cIdx];
      if(val===null||val===undefined){
        td.innerHTML='<span class="db-null">NULL</span>';
      }else{
        const s=String(val);
        const isLong=s.length>36||colName.indexOf('avatar')>=0||colName.indexOf('key')>=0||colName.indexOf('signature')>=0||colName.indexOf('ciphertext')>=0;
        if(isLong){
          const preview=s.length>42?s.slice(0,42)+'…':s;
          td.innerHTML=`<button class='db-cell-btn' title='Bấm để xem đầy đủ (${s.length} ký tự)' onclick="openCellModal('${sourceKey}',${rIdx},${cIdx})">${escHtml(preview)}</button>`;
        }else{
          td.textContent=s;
        }
      }
      tr.appendChild(td);
    });
    bd.appendChild(tr);
  });
}
async function loadDbTableData(){
  if(!staffToken||!dbActiveTable)return;
  const badge=document.getElementById('dbActiveTableBadge'); if(badge)badge.textContent=dbActiveTable;
  const q=document.getElementById('dbSearchInput')?document.getElementById('dbSearchInput').value.trim():'';
  try{
    const url=`/api/db/table?name=${encodeURIComponent(dbActiveTable)}&limit=${dbTableLimit}&offset=${dbTableOffset}&q=${encodeURIComponent(q)}`;
    const r=await authFetch(url);
    const d=await r.json();
    if(!r.ok||d.error){
      document.getElementById('dbRawBody').innerHTML=`<tr><td style='color:#b91c1c;padding:16px;'>${escHtml(d.error||'Lỗi tải bảng')}</td></tr>`;
      return;
    }
    dbTableTotalRows=d.totalRows||0;
    dbRenderedCols=d.columns||[]; dbRenderedRows=d.rows||[];
    renderExplorerGrid('dbRawHead','dbRawBody',dbRenderedCols,dbRenderedRows,'table');
    const from=dbTableTotalRows===0?0:(dbTableOffset+1);
    const to=Math.min(dbTableTotalRows,dbTableOffset+dbRenderedRows.length);
    document.getElementById('dbPageInfo').textContent=`${from}-${to} / ${dbTableTotalRows} dòng`;
    document.getElementById('dbPrevBtn').disabled=(dbTableOffset<=0);
    document.getElementById('dbNextBtn').disabled=(dbTableOffset+dbTableLimit>=dbTableTotalRows);
    const sb=document.getElementById('dbSchemaBody'); if(sb){sb.innerHTML='';(d.schema||[]).forEach(col=>{
      const tr=document.createElement('tr');
      tr.innerHTML=`<td>${col.cid}</td><td><b>${escHtml(col.name)}</b></td><td><span class='code-pill'>${escHtml(col.type||'TEXT')}</span></td><td>${col.pk?'<span class="pill-ok">PK</span>':'-'}</td><td>${col.notNull?'Có':'Không'}</td><td>${col.defaultValue===null?'<span class="db-null">NULL</span>':escHtml(col.defaultValue)}</td><td>${col.fk?escHtml(col.fk):'-'}</td>`;
      sb.appendChild(tr);
    });}
    const ddl=document.getElementById('dbDdlBox'); if(ddl)ddl.textContent=d.ddl||'(Không có DDL)';
  }catch(e){}
}
async function runReadOnlySql(){
  if(!staffToken)return;
  const sql=document.getElementById('dbSqlInput').value;
  const meta=document.getElementById('dbSqlMeta');
  meta.style.color='#475569'; meta.textContent='Đang thực thi truy vấn...';
  try{
    const r=await authFetch('/api/db/query',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sql,maxRows:100})});
    const d=await r.json();
    if(!r.ok||!d.ok){
      meta.style.color='#b91c1c'; meta.textContent='✗ '+(d.error||'Lỗi SQL');
      document.getElementById('dbSqlHead').innerHTML=''; document.getElementById('dbSqlBody').innerHTML='';
      return;
    }
    dbSqlRenderedCols=d.columns||[]; dbSqlRenderedRows=d.rows||[];
    renderExplorerGrid('dbSqlHead','dbSqlBody',dbSqlRenderedCols,dbSqlRenderedRows,'sql');
    meta.style.color='#047857';
    meta.textContent=`✓ Trả về ${d.rowCount} dòng trong ${d.elapsedMs} ms${d.truncated?' (giới hạn hiển thị 100 dòng)':''}`;
  }catch(e){meta.style.color='#b91c1c';meta.textContent='✗ Lỗi kết nối BridgeServer';}
}
function openCellModal(sourceKey,rIdx,cIdx){
  const cols=sourceKey==='sql'?dbSqlRenderedCols:dbRenderedCols;
  const rows=sourceKey==='sql'?dbSqlRenderedRows:dbRenderedRows;
  if(!rows[rIdx])return;
  const colName=cols[cIdx]||('Cột '+cIdx);
  const raw=rows[rIdx][cIdx];
  const txt=raw===null||raw===undefined?'NULL':String(raw);
  cellModalRawText=txt;
  document.getElementById('cellModalTitle').textContent='Cột: '+colName;
  document.getElementById('cellModalMeta').textContent=`Bảng: ${sourceKey==='sql'?'SQL Query':dbActiveTable} • Độ dài: ${txt.length} ký tự`;
  document.getElementById('cellModalContent').textContent=txt;
  const wrap=document.getElementById('cellModalPreviewWrap');
  const img=document.getElementById('cellModalImg');
  const clean=txt.replace(/\s+/g,'');
  const looksImg=clean.length>20&&(clean.startsWith('UklGR')||clean.startsWith('iVBOR')||clean.startsWith('/9j/')||clean.startsWith('data:image/'));
  if(looksImg){
    img.src=clean.startsWith('data:image/')?clean:('data:image/webp;base64,'+clean);
    wrap.style.display='block';
  }else{
    img.removeAttribute('src'); wrap.style.display='none';
  }
  document.getElementById('cellInspectorModal').style.display='flex';
}
function closeCellModal(){const m=document.getElementById('cellInspectorModal');if(m)m.style.display='none';}
async function copyCellModalText(){try{await navigator.clipboard.writeText(cellModalRawText);}catch(e){}}
async function downloadSqliteDb(){
  if(!staffToken)return;
  try{
    const r=await authFetch('/api/db/download');
    if(!r.ok){alert('Không thể tải bản đã che của CSDL');return;}
    const blob=await r.blob();
    const url=URL.createObjectURL(blob);
    const a=document.createElement('a'); a.href=url; a.download='smartcard-da-che.db';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1500);
  }catch(e){alert('Lỗi tải file SQLite: '+e);}
}
let lastChipDump=null;
async function loadChipDump(withPin){
  if(!staffToken)return;
  const banner=document.getElementById('eepromBanner');
  const show=(ok,msg)=>{if(banner){banner.className='kiosk-banner '+(ok?'ok':'err');banner.textContent=(ok?'✓ ':'✗ ')+msg;}};
  let campusPin=''; let walletPin='';
  if(withPin){
    campusPin=(document.getElementById('eepromCampusPin')?.value||'').trim();
    walletPin=(document.getElementById('eepromWalletPin')?.value||'').trim();
    if(!campusPin&&!walletPin) campusPin='123456';
    if(campusPin&&!walletPin) walletPin=campusPin;
  }
  const btns=document.querySelectorAll('.eeprom-btn'); btns.forEach(b=>{b.disabled=true;});
  try{
    const r=await authFetch('/api/chip/dump',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({campusPin,walletPin})});
    const d=await r.json();
    const meta=document.getElementById('eepromMeta');
    if(meta) meta.textContent=`Đầu đọc: ${d.reader||'-'} • Thẻ: ${d.activeStudentId||'Chưa định danh'}${d.physicalReader?' (Đầu đọc vật lý PC/SC)':''}`;
    if(!r.ok||!d.ok){lastChipDump=null;show(false,d.message||'Không đọc được chip.');document.getElementById('eepromContent').innerHTML='';return;}
    if(withPin){
      const okBoth=(!d.campus.pinAttempted||d.campus.pinVerified)&&(!d.wallet.pinAttempted||d.wallet.pinVerified);
      show(okBoth,`Campus: ${d.campus.pinMessage} • Ví: ${d.wallet.pinMessage}`);
    }else{if(banner)banner.className='kiosk-banner';}
    lastChipDump=d;
    renderChipDump(d);
  }catch(e){show(false,'Không kết nối được BridgeServer.');}
  finally{btns.forEach(b=>{b.disabled=false;});}
}
function focusChipPin(inputId){
  const el=document.getElementById(inputId);
  if(!el)return;
  el.scrollIntoView({behavior:'smooth',block:'center'});
  setTimeout(()=>{el.focus();el.select&&el.select();},180);
}
async function copyChipVal(btn,kind){
  if(!lastChipDump)return;
  let text='';
  if(kind==='aes'){text=lastChipDump.campus?.aesCipherHex||'';}
  else if(kind==='crsa'){const c=lastChipDump.campus||{};text=`N: ${c.modulusHex||''}\nE: ${c.exponentHex||''} (${c.exponentDec||''})`;}
  else if(kind==='wrsa'){const w=lastChipDump.wallet||{};text=`N: ${w.modulusHex||''}\nE: ${w.exponentHex||''} (${w.exponentDec||''})`;}
  if(!text)return;
  try{await navigator.clipboard.writeText(text);}catch(e){const ta=document.createElement('textarea');ta.value=text;document.body.appendChild(ta);ta.select();document.execCommand('copy');ta.remove();}
  const old=btn.textContent; btn.textContent='Đã chép ✓'; btn.disabled=true;
  setTimeout(()=>{btn.textContent=old;btn.disabled=false;},1300);
}
function renderChipLogsRows(logs){
  if(!logs||!logs.length) return '<tr><td colspan="4" style="color:#64748b;text-align:center;">Chưa có bản ghi nhật ký trên chip.</td></tr>';
  return logs.map((l,i)=>`<tr><td>${i+1}</td><td><b>${escHtml(l.typeLabel)}</b></td><td><span class='code-pill'>${escHtml(l.itemCodeHex)}</span></td><td>${escHtml(l.timeText||String(l.timestampSec))}</td></tr>`).join('');
}
const STORE_FIELDS=['MSSV','Họ và tên','Ngày sinh','Lớp','Khoa'];
function hexBytes(hex){return String(hex||'').match(/../g)||[];}
function numBytes(n,size){return hexBytes(Number(n||0).toString(16).toUpperCase().padStart(size*2,'0')).join(' ');}
function storedProfileBytes(profileHex){
  let f=0;
  const out=hexBytes(profileHex).map(b=>{if(b==='7C'&&f<4){f++;return {b,k:'s'};}return {b,k:f};});
  const pad=16-out.length%16;
  for(let i=0;i<pad;i++)out.push({b:numBytes(pad,1),k:'p'});
  return out;
}
function cipherByFieldHtml(c){
  const cipher=hexBytes(c.aesCipherHex);
  const open=!!(c.pinVerified&&c.profileHex);
  const plain=open?storedProfileBytes(c.profileHex):[];
  const paint=list=>list.map(x=>'<span class="sf'+x.k+'">'+x.b+'</span>').join(' ');
  const step=(cls,t,s)=>`<div class='enc-step ${cls}'><b>${t}</b><span>${s}</span></div>`;
  const flow=`<div class='enc-flow'>${step('','1. Chữ gốc','5 thông tin nối bằng dấu |')}<i>→</i>${step('','2. Đổi thành byte','UTF-8, đệm cho đủ khối 16 byte')}<i>→</i>${step('key','3. Mã hóa AES-128 CBC','Khóa = SHA-1(muối + PIN), chỉ chip biết')}<i>→</i>${step('','4. Lưu vào EEPROM',cipher.length+' / 256 byte')}</div>`;
  if(!cipher.length)return flow+`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>Thẻ này chưa có hồ sơ sinh viên.</div></div>`;
  const values=[c.studentId,c.fullName,c.dob,c.className,c.department];
  const legend=STORE_FIELDS.map((n,i)=>`<span class='store-tag sf${i}'>${n}</span>`).join('')+`<span class='store-tag sfs'>Dấu |</span><span class='store-tag sfp'>Byte đệm</span>`;
  const text=values.map((v,i)=>'<span class="sf'+i+'">'+escHtml(v||'')+'</span>').join('<span class="sfs">|</span>');
  const head=open?`<div class='store-row'><div class='store-row-head'><b>Chữ gốc</b><span class='enc-legend'>${legend}</span></div><div class='store-hex'>${text}</div></div>`
    :`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Chưa nhập PIN: chỉ thấy bản mã bên dưới. Nhập PIN Thẻ SV để xem từng byte trước khi mã hóa.</div><button type='button' class='btn-soft btn-sm' onclick="focusChipPin('eepromCampusPin')">Nhập PIN Thẻ SV</button></div>`;
  let rows='';
  for(let o=0;o<cipher.length;o+=16){
    const after=`<span class='enc-lbl'>Sau</span><div class='store-hex'>${paint(cipher.slice(o,o+16).map(b=>({b,k:'c'})))}</div>`;
    rows+=`<div class='store-row'><div class='store-row-head'><b>Khối ${o/16+1}</b><span class='cell-sub'>byte ${o} – ${o+15}</span></div><div class='enc-pair'>${open?`<span class='enc-lbl'>Trước</span><div class='store-hex'>${paint(plain.slice(o,o+16))}</div>`:''}${after}</div></div>`;
  }
  const photo=c.pinVerified?(c.avatarBytesLen||0)+' byte, mã hóa AES-128 CTR bằng khóa ngẫu nhiên riêng của ảnh':'Mã hóa AES-128 CTR. Thẻ không cho đọc bản mã ảnh; nhập PIN để xem ảnh đã giải mã.';
  rows+=`<div class='store-row'><div class='store-row-head'><b>Ảnh chân dung</b><span class='cell-sub'>${photo}</span></div></div>`;
  return flow+head+rows;
}
function renderChipDump(d){
  const box=document.getElementById('eepromContent'); if(!box)return;
  const c=d.campus||{}; const w=d.wallet||{};
  const cTries=c.triesLeft<0?'<span class="pill-wait">?</span>':(c.triesLeft===0?'<span class="pill-warn">Khóa PIN (0/3)</span>':`<span class='pill-ok'>Còn ${c.triesLeft}/3 lần</span>`);
  const wTries=w.triesLeft<0?'<span class="pill-wait">?</span>':(w.triesLeft===0?'<span class="pill-warn">Khóa PIN (0/3)</span>':`<span class='pill-ok'>Còn ${w.triesLeft}/3 lần</span>`);
  const unlockedCnt=(c.pinVerified?1:0)+(w.pinVerified?1:0);
  const pinZoneClass=unlockedCnt===2?'eeprom-zone pin':'eeprom-zone pin locked';
  const pinZonePill=unlockedCnt===2?'<span class="pill-ok">Đã mở 2/2</span>':(unlockedCnt===1?'<span class="pill-info">Đã mở 1/2</span>':'<span class="pill-wait">Chưa mở khóa</span>');
  const veInfo=d.virtualEeprom?`${formatBytes(d.virtualEeprom.fileSizeBytes)} (${(d.virtualEeprom.entries||[]).length} khóa)`:(d.physicalReader?'Thẻ Java Card vật lý':'-');
  const avBlock=c.avatarBase64?
    `<div style='display:flex;flex-direction:column;align-items:center;gap:5px;'><img class='eeprom-avatar' src='data:image/webp;base64,${escHtml(c.avatarBase64)}' alt='Ảnh trên chip'/><span class='cell-sub'>${c.avatarBytesLen} B • ${c.avatarChunks} gói</span></div>`:
    `<div class='eeprom-avatar-empty'>Chưa có ảnh<br>(0 B)</div>`;
  const profContent=c.pinVerified?`
    <div class='eeprom-profile-wrap'>
      ${avBlock}
      <div class='eeprom-kv-grid'>
        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>MSSV</div><div class='eeprom-kv-val'>${escHtml(c.studentId||'-')}</div></div>
        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Họ và tên</div><div class='eeprom-kv-val'>${escHtml(c.fullName||'-')}</div></div>
        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Ngày sinh</div><div class='eeprom-kv-val'>${escHtml(c.dob||'-')}</div></div>
        <div class='eeprom-kv-item'><div class='eeprom-kv-lbl'>Lớp / Khoa</div><div class='eeprom-kv-val'>${escHtml(c.className||'-')} • ${escHtml(c.department||'-')}</div></div>
      </div>
    </div>
    <div class='eeprom-metrics'>
      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Điểm rèn luyện (80 30)</div><div class='eeprom-metric-val'>${c.trainingScore}</div></div>
      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Điểm danh</div><div class='eeprom-metric-val'>${c.attendanceCount} <span style='font-size:12px;font-weight:500;color:var(--ink-3);'>buổi</span></div></div>
      <div class='eeprom-metric'><div class='eeprom-metric-lbl'>Sách đang mượn</div><div class='eeprom-metric-val'>${c.borrowedCount} ${c.borrowedBooks&&c.borrowedBooks.length?('<div style="margin-top:4px;display:flex;gap:4px;flex-wrap:wrap;">'+c.borrowedBooks.map(x=>'<span class="code-pill">'+escHtml(x)+'</span>').join('')+'</div>'):''}</div></div>
    </div>`:
    `<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Hồ sơ sinh viên, ảnh chân dung (<span class='code-pill'>80 23</span>) và học vụ (<span class='code-pill'>80 30</span>) đang được mã hóa AES-128 trên chip.</div><button type='button' class='btn-soft btn-sm' onclick="focusChipPin('eepromCampusPin')">Nhập PIN Thẻ SV</button></div>`;
  const wContent=w.pinVerified?`
    <div class='eeprom-balance-hero'>
      <div><div class='eeprom-kv-lbl'>Số dư khả dụng trên BankWalletApplet</div><div class='eeprom-balance-num'>${Number(w.balance||0).toLocaleString('vi-VN')} đ</div></div>
      <span class='pill-ok'>Đã giải mã qua PIN Ví</span>
    </div>`:
    `<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Số dư Ví điện tử (<span class='code-pill'>80 42</span>) và nhật ký chi tiêu cần xác thực PIN Ví độc lập trước khi đọc.</div><button type='button' class='btn-soft btn-sm' onclick="focusChipPin('eepromWalletPin')">Nhập PIN Ví</button></div>`;
  box.innerHTML=`
    <div class='panel-card'>
      <div class='panel-head'>
        <div><h2 class='panel-title'>Tổng quan Chip &amp; Phân vùng bảo mật 3 lớp</h2><div class='panel-sub'>Bức tranh toàn cảnh dữ liệu lưu trong EEPROM của thẻ đang đặt trên đầu đọc</div></div>
      </div>
      <div class='eeprom-summary-grid'>
        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>Thẻ trên đầu đọc</div><div class='eeprom-stat-val'><svg class='chip' aria-hidden='true'><use href='#i-chip'/></svg><span>${escHtml(d.activeStudentId||'Chưa định danh')}</span></div><div class='eeprom-stat-sub'>${escHtml(d.reader)}</div></div>
        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>PIN Thẻ SV (Campus)</div><div class='eeprom-stat-val'>${cTries}</div><div class='eeprom-stat-sub'>${c.pinVerified?'Đã mở khóa phiên đọc':'Chưa nhập PIN — đang khóa'}</div></div>
        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>PIN Ví (BankWallet)</div><div class='eeprom-stat-val'>${wTries}</div><div class='eeprom-stat-sub'>${w.pinVerified?'Đã mở khóa phiên đọc':'Chưa nhập PIN — đang khóa'}</div></div>
        <div class='eeprom-stat'><div class='eeprom-stat-lbl'>Tài nguyên trên chip</div><div class='eeprom-stat-val'>${escHtml(veInfo)}</div><div class='eeprom-stat-sub'>AES ${c.aesCipherLen||0}B • RSA-1024 (${c.modulusLen||0}B)</div></div>
      </div>
      <div class='eeprom-zones'>
        <div class='eeprom-zone pub'>
          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>1. Vùng công khai</span><span class='pill-info'>Không cần PIN</span></div>
          <ul class='eeprom-zone-list'>
            <li>Bản mã <b>AES-128 CBC</b> thô (<span class='code-pill'>80 21 01</span>).</li>
            <li><b>Public Key RSA-1024</b> Campus &amp; Ví (<span class='code-pill'>80 13</span>).</li>
          </ul>
        </div>
        <div class='${pinZoneClass}'>
          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>2. Vùng bảo vệ bởi PIN</span>${pinZonePill}</div>
          <ul class='eeprom-zone-list'>
            <li>Hồ sơ chữ (<span class='code-pill'>80 21 00</span>), ảnh (<span class='code-pill'>80 23</span>), học vụ (<span class='code-pill'>80 30</span>).</li>
            <li>Số dư Ví (<span class='code-pill'>80 42</span>) &amp; nhật ký vòng 10 mục (<span class='code-pill'>80 33</span>).</li>
          </ul>
        </div>
        <div class='eeprom-zone hard'>
          <div class='eeprom-zone-head'><span class='eeprom-zone-title'>3. Vùng khóa cứng phần cứng</span><span class='pill-warn'>Bất khả xâm phạm</span></div>
          <ul class='eeprom-zone-list'>
            <li><b>Private Key RSA-1024</b>: chỉ ký nội bộ (<span class='code-pill'>80 14</span>, <span class='code-pill'>80 31</span>, <span class='code-pill'>80 40/41</span>).</li>
            <li><b>OwnerPIN, PUK 8 số, pinSalt 16B &amp; Khóa AES-128</b>: chip tự so khớp (<span class='code-pill'>80 10</span>), không có lệnh đọc ra.</li>
          </ul>
        </div>
      </div>
    </div>
    <div class='eeprom-applets-grid'>
      <div class='panel-card'>
        <div class='panel-head'>
          <div class='eeprom-applet-head'><div class='eeprom-applet-badge campus'>1</div><div><h2 class='panel-title'>SmartCampusApplet</h2><div class='panel-sub'><span class='code-pill'>${escHtml(c.aid||'')}</span> • ${c.hasProfile?'Đã nạp hồ sơ':'Chưa có hồ sơ'}</div></div></div>
          ${c.pinVerified?'<span class="pill-ok">Đã mở khóa PIN</span>':'<span class="pill-wait">Chưa mở khóa PIN</span>'}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Hồ sơ sinh viên, ảnh &amp; học vụ <span class='code-pill'>80 21 00</span> <span class='code-pill'>80 23</span> <span class='code-pill'>80 30</span></span></div>
          ${profContent}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Hồ sơ được mã hóa như thế nào <span class='code-pill'>80 21 01</span></span><button type='button' class='eeprom-copy-btn' onclick="copyChipVal(this,'aes')">Chép hex</button></div>
          <div class='eeprom-hex-meta'><span>Độ dài bản mã: <b>${c.aesCipherLen||0} byte</b></span><span>Mỗi khối 16 byte; màu cho biết byte thuộc thông tin nào</span></div>
          ${cipherByFieldHtml(c)}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Public Key RSA-1024 Campus <span class='code-pill'>80 13 01/02</span></span><button type='button' class='eeprom-copy-btn' onclick="copyChipVal(this,'crsa')">Chép khóa</button></div>
          <div class='eeprom-hex-meta'><span>Modulus N: <b>${c.modulusLen||0} byte</b></span><span>Exponent E: <b>${escHtml(c.exponentHex||'-')}</b> (${escHtml(c.exponentDec||'-')})</span></div>
          <div class='eeprom-hex-box'>${escHtml(c.modulusHex||'(Chưa có)')}</div>
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Nhật ký vòng trên chip <span class='code-pill'>80 33</span></span><span class='cell-sub'>Tối đa 10 mục gần nhất</span></div>
          ${c.pinVerified?`<div class='table-wrap' style='background:#fff;'><table><thead><tr><th>#</th><th>Loại</th><th>Mã</th><th>Thời gian</th></tr></thead><tbody>${renderChipLogsRows(c.logs)}</tbody></table></div>`:`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Cần xác thực PIN Thẻ SV để đọc nhật ký vòng lưu trên chip.</div></div>`}
        </div>
      </div>
      <div class='panel-card'>
        <div class='panel-head'>
          <div class='eeprom-applet-head'><div class='eeprom-applet-badge wallet'>2</div><div><h2 class='panel-title'>BankWalletApplet</h2><div class='panel-sub'><span class='code-pill'>${escHtml(w.aid||'')}</span> • ${w.ready?'Ví sẵn sàng':'Ví đang khóa'}</div></div></div>
          ${w.pinVerified?'<span class="pill-ok">Đã mở khóa PIN Ví</span>':'<span class="pill-wait">Chưa mở khóa PIN Ví</span>'}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Số dư Ví trên chip <span class='code-pill'>80 42</span></span></div>
          ${wContent}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Public Key RSA-1024 Ví <span class='code-pill'>80 13 01/02</span></span><button type='button' class='eeprom-copy-btn' onclick="copyChipVal(this,'wrsa')">Chép khóa</button></div>
          <div class='eeprom-hex-meta'><span>Modulus N: <b>${w.modulusLen||0} byte</b></span><span>Exponent E: <b>${escHtml(w.exponentHex||'-')}</b> (${escHtml(w.exponentDec||'-')})</span></div>
          <div class='eeprom-hex-box'>${escHtml(w.modulusHex||'(Chưa có)')}</div>
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Nhật ký vòng Ví trên chip <span class='code-pill'>80 33</span></span><span class='cell-sub'>Tối đa 10 mục gần nhất</span></div>
          ${w.pinVerified?`<div class='table-wrap' style='background:#fff;'><table><thead><tr><th>#</th><th>Loại</th><th>Mã</th><th>Thời gian</th></tr></thead><tbody>${renderChipLogsRows(w.logs)}</tbody></table></div>`:`<div class='eeprom-locked-box'><div class='eeprom-locked-msg'>🔒 Cần xác thực PIN Ví để đọc lịch sử giao dịch lưu trên chip.</div></div>`}
        </div>
        <div class='eeprom-block'>
          <div class='eeprom-block-head'><span class='eeprom-block-title'>Cơ chế tách biệt bảo mật Ví</span><span class='pill-ok'>Độc lập Campus</span></div>
          <div class='panel-sub' style='margin-top:0;line-height:1.55;color:var(--ink-2);'>BankWalletApplet quản lý <b>PIN Ví riêng (6 số)</b>, <b>PUK Ví riêng</b> và cặp khóa <b>RSA-1024 ký giao dịch</b> (<span class='code-pill'>80 40 / 80 41</span>) tách biệt hoàn toàn khỏi SmartCampusApplet.</div>
        </div>
      </div>
    </div>
  `;
}
document.addEventListener('keydown',e=>{if(e.key==='Escape'){const cm=document.getElementById('cellInspectorModal');if(cm&&cm.style.display==='flex'){closeCellModal();}else if(apduPopupOpen){setApduPopupOpen(false);}}});
async function initWebConsole(){
  if(staffToken){
    try{
      const r=await fetch('/api/auth/me',{headers:{'Authorization':'Bearer '+staffToken}});
      if(r.ok){staffProfile=await r.json();staffSessionReady(!!staffProfile.mustChangePassword);return;}
    }catch(e){}
    staffToken=''; staffProfile=null;
    try{sessionStorage.removeItem('smartid_staff_token');}catch(e){}
  }
  applyStaffUi();
}
initWebConsole();
setInterval(tickAttendanceCountdowns, 1000);
setInterval(refreshSessions, 2000);
setInterval(refreshDb, 3000);
setInterval(refreshLibraryKiosk, 3000);
setInterval(pollApduMonitor, 700);
