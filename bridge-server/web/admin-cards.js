const ADM_DEPTS=['An toàn thông tin','Công nghệ thông tin','Điện tử viễn thông','Kỹ thuật phần mềm','Khoa học máy tính'];
const ADM_REASONS=['Mất thẻ','Hỏng chip vật lý','Thôi học / Tốt nghiệp','Nghi ngờ giả mạo / Khác'];
const ADM_STATUS={ACTIVE:['Hoạt động','adm-st-ok'],PIN_LOCKED:['Khóa PIN','adm-st-warn'],REVOKED:['Thu hồi','adm-st-bad'],EXPIRED:['Hết hạn','adm-st-wait']};
const ADM_ACTIONS={ADMIN_LOGIN:'Đăng nhập quản trị',ADMIN_LOGOUT:'Đăng xuất quản trị',CHANGE_ADMIN_PASSWORD:'Đổi mật khẩu quản trị',CREATE_ADMIN_ACCOUNT:'Tạo tài khoản cán bộ',ASSIGN_COURSE:'Phân công học phần',STAFF_LOCK:'Khóa tài khoản cán bộ',STAFF_UNLOCK:'Mở khóa tài khoản cán bộ',STAFF_SET_ROLE:'Đổi vai trò cán bộ',STAFF_RESET_PASSWORD:'Đặt lại mật khẩu cán bộ',ISSUE_CARD:'Phát hành thẻ',UPDATE_CARD:'Cập nhật thông tin thẻ',UPSERT_CARD:'Cập nhật thông tin thẻ',RSA_AUTH_FAILED:'Đăng nhập thẻ thất bại',REISSUE_CARD:'Cấp lại thẻ',REISSUE:'Cấp lại thẻ',REVOKE_CARD:'Thu hồi thẻ',LOCK_BY_PUK:'Khóa thẻ bằng PUK',ADMIN_REAUTH_FAILED:'Xác nhận mật khẩu quản trị thất bại',UNBLOCK_BY_PUK:'Mở khóa bằng PUK',STUDENT_PIN_CHANGED:'Sinh viên đổi PIN',VERIFY_IDENTITY_QR:'Xác thực QR định danh',ADMIN_TOPUP:'Nạp tiền tại quầy',WALLET_CREDIT:'Nạp tiền vào ví',WALLET_DEBIT:'Thanh toán bằng ví',BORROW_BOOK:'Mượn sách',RETURN_BOOK:'Trả sách',OPEN_ATT_SESSION:'Mở phiên điểm danh',CLOSE_ATT_SESSION:'Đóng phiên điểm danh',PIN_RESET_OTP_SENT:'Gửi mã OTP đặt lại PIN',PIN_RESET_BY_OTP:'Sinh viên đặt lại PIN Thẻ SV (OTP)',WALLET_PIN_RESET_BY_OTP:'Sinh viên đặt lại PIN Ví (OTP)',EMAIL_CHANGE_OTP_SENT:'Gửi mã xác minh email mới',EMAIL_CHANGED:'Sinh viên đổi email nhận mã',ONLINE_TOPUP_PAID:'Đã nhận tiền nạp online',ONLINE_TOPUP_APPLIED:'Nạp online vào thẻ',ONLINE_TOPUP_RECONCILED:'Đối soát nạp online',ACCOUNT_PAYMENT:'Trả bằng số dư tài khoản',ACCOUNT_PIN_SET:'Dùng PIN Ví cho số dư tài khoản',FEE_INVOICE_CREATED:'Tạo đơn thu',FEE_INVOICE_CANCEL:'Hủy đơn thu',FEE_INVOICE_PAID:'Sinh viên nộp đơn thu',TOPUP_REFUND_STARTED:'Bắt đầu hoàn tiền nạp',TOPUP_REFUNDED:'Đã hoàn tiền nạp',TOPUP_REFUND_CANCELLED:'Hủy hoàn tiền nạp',BANK_PAYMENT_PAID:'Đã nhận chuyển khoản thanh toán',BANK_TRANSFER_REVIEW:'Chuyển khoản cần xử lý thủ công',BANK_TRANSFER_HANDLED:'Đã xử lý khoản chuyển lệch',POS_CHARGE_STARTED:'Đặt khoản thu lên máy POS',POS_CHARGE_CANCELLED:'Hủy khoản thu trên máy POS',POS_CHARGE_PAID:'Thanh toán tại máy POS',POS_CHARGE_REJECTED:'Từ chối khoản thu POS (sai PIN)',POS_RECEIPT_INVALID:'Biên lai POS không hợp lệ',POS_CHARGE_UNKNOWN:'Khoản thu POS chưa rõ kết quả'};
let admCards=[]; let admDetail=null; let admIssueAvatarB64=''; let admIssueHasPhoto=false; let admEditAvatarB64='';
function admMoney(n){return Number(n||0).toLocaleString('vi-VN')+' đ';}
function admTime(s){if(!s||s<=0)return '--';const d=new Date(s*1000);const p=n=>String(n).padStart(2,'0');return p(d.getDate())+'/'+p(d.getMonth()+1)+'/'+d.getFullYear()+' '+p(d.getHours())+':'+p(d.getMinutes());}
function admStatus(st){const s=ADM_STATUS[st]||[st||'--','adm-st-wait'];return `<span class='adm-st ${s[1]}'>${escHtml(s[0])}</span>`;}
function admActionLabel(a){if(!a)return 'Hoạt động khác';return ADM_ACTIONS[a]||(a.startsWith('ATTENDANCE_')?'Điểm danh':a);}
function admActorRole(r){return r==='CARD'?'Thẻ sinh viên':roleLabel(r);}
function admList(d,key){return Array.isArray(d)?d:((d&&Array.isArray(d[key]))?d[key]:[]);}
async function admJson(url,opts){
  let r; try{r=await authFetch(url,opts);}catch(e){return {ok:false,status:0,data:{message:'Không kết nối được máy chủ.'}};}
  let d={}; try{d=await r.json();}catch(e){}
  return {ok:r.ok,status:r.status,data:d||{}};
}
function admPost(url,body){return admJson(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});}
function admMsg(res,fallback){const d=res.data||{};return d.message||d.error||(res.ok?(fallback||'Xong.'):('Lỗi máy chủ (HTTP '+res.status+').'));}
function admSucceeded(res){const d=res.data||{};return res.ok&&d.ok!==false&&d.created!==false&&d.changed!==false;}
function admNote(text,kind){return `<div class='adm-note ${kind}'>${escHtml(text)}</div>`;}
function admToast(text,ok){const t=document.getElementById('admToast');if(!t)return;t.textContent=text;t.className='adm-toast '+(ok?'ok':'bad')+' show';clearTimeout(admToast.timer);admToast.timer=setTimeout(()=>t.classList.remove('show'),5000);}
async function admBusy(btn,fn){const old=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent='Đang xử lý...';}try{return await fn();}finally{if(btn){btn.disabled=false;btn.textContent=old;}}}
function admVal(id){const el=document.getElementById(id);return el?String(el.value||'').trim():'';}
function admOpenModal(title,html){document.getElementById('admModalTitle').textContent=title;document.getElementById('admModalBody').innerHTML=html;document.getElementById('admModal').style.display='flex';}
function admCloseModal(){const m=document.getElementById('admModal');if(m)m.style.display='none';admDetail=null;}
function admClearState(){admCards=[];admCloseModal();['admCardsBody','admAuditBody','staffBody','staffCoursesBody','admIssueResult','bankTransfersBody','bankOrdersBody','bankOrdersMeta','feeBody','feeMeta'].forEach(id=>{const el=document.getElementById(id);if(el)el.innerHTML='';});}
function admDeptOptions(selected){const list=ADM_DEPTS.slice();if(selected&&!list.includes(selected))list.push(selected);return list.map(d=>`<option ${d===selected?'selected':''}>${escHtml(d)}</option>`).join('');}
function admIsoDate(d){return d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0');}
function admAge(y,mo,d,t){let a=t.getFullYear()-y;if(t.getMonth()+1<mo||(t.getMonth()+1===mo&&t.getDate()<d))a--;return a;}
/* The picker only offers ages 16-70, the range the server accepts. */
function admDobBounds(){const t=new Date();return {min:admIsoDate(new Date(t.getFullYear()-71,t.getMonth(),t.getDate()+1)),max:admIsoDate(new Date(t.getFullYear()-16,t.getMonth(),t.getDate()))};}
function admDobAttrs(){const b=admDobBounds();return "type='date' min='"+b.min+"' max='"+b.max+"'";}
function admIsoToDob(iso){const p=iso.split('-');return p[2]+'/'+p[1]+'/'+p[0];}
function admDobToIso(s){const m=/^([0-9]{2})[/]([0-9]{2})[/]([0-9]{4})$/.exec(s||'');return m?m[3]+'-'+m[2]+'-'+m[1]:'';}
/* Why the yyyy-MM-dd value of a date input is not a valid birth date, or ''. */
function admDobError(iso){
  if(!iso)return 'Vui lòng chọn ngày sinh.';
  const m=/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/.exec(iso);if(!m)return 'Ngày sinh không hợp lệ.';
  const y=+m[1],mo=+m[2],d=+m[3];const dt=new Date(y,mo-1,d);
  if(dt.getFullYear()!==y||dt.getMonth()!==mo-1||dt.getDate()!==d)return 'Ngày sinh không hợp lệ.';
  const t=new Date();if(iso>admIsoDate(t))return 'Ngày sinh không được ở tương lai.';
  const age=admAge(y,mo,d,t);
  if(age<16)return 'Sinh viên phải từ 16 tuổi trở lên (ngày sinh này mới '+age+' tuổi).';
  if(age>70)return 'Tuổi vượt quá 70, vui lòng kiểm tra lại năm sinh.';
  return '';
}

/* ---------- Danh sách thẻ ---------- */
async function admLoadCards(){
  const res=await admJson('/api/cards');
  if(!res.ok){admToast(admMsg(res),false);return;}
  admCards=admList(res.data,'cards');admRenderCards();
}
function admRenderCards(){
  const body=document.getElementById('admCardsBody');if(!body)return;
  const q=admVal('admSearch').toLowerCase();const f=admVal('admFilter');
  const counts={ALL:admCards.length,ACTIVE:0,PIN_LOCKED:0,REVOKED:0,EXPIRED:0};
  admCards.forEach(c=>{if(counts[c.cardStatus]!==undefined)counts[c.cardStatus]++;});
  Object.keys(counts).forEach(k=>{const el=document.getElementById('admCount'+k);if(el)el.textContent=counts[k];});
  const rows=admCards.filter(c=>(!f||c.cardStatus===f)&&(!q||[c.studentId,c.fullName,c.className,c.department,c.cardSerial].some(v=>String(v||'').toLowerCase().includes(q))));
  if(!rows.length){body.innerHTML=`<tr><td colspan='6' class='adm-empty'>${admCards.length?'Không có thẻ nào khớp bộ lọc.':'Chưa có thẻ nào được phát hành.'}</td></tr>`;return;}
  body.innerHTML=rows.map(c=>`<tr><td class='nw'><span class='code-pill'>${escHtml(c.studentId)}</span></td><td>${escHtml(c.fullName)}<div class='cell-sub'>${escHtml(c.dob)}</div></td><td>${escHtml(c.className)}<div class='cell-sub'>${escHtml(c.department)}</div></td><td class='num nw'>${admMoney(c.walletBalance)}</td><td>${admStatus(c.cardStatus)}</td><td class='nw'><button class='btn-soft btn-sm' data-sid='${escHtml(c.studentId)}' onclick='admOpenCard(this.dataset.sid)'>Chi tiết</button></td></tr>`).join('');
}

/* ---------- Chi tiết thẻ ---------- */
async function admOpenCard(sid){
  const res=await admJson('/api/cards/detail?studentId='+encodeURIComponent(sid));
  if(!res.ok||!res.data.card){admToast(admMsg(res,'Không tải được thông tin thẻ.'),false);return;}
  admDetail=res.data;admRenderDetail();
}
function admRenderDetail(){
  const c=admDetail.card;const st=c.cardStatus;const revoked=st==='REVOKED';const expired=st==='EXPIRED';
  const kv=(k,v)=>`<div><div class='lbl'>${k}</div><div class='adm-v'>${v}</div></div>`;
  const acts=[];
  if(!revoked)acts.push(`<button class='btn-soft btn-sm' onclick='admShowEdit()'>Sửa thông tin</button>`);
  if(!revoked)acts.push(`<button class='btn-soft btn-sm' onclick='admShowPuk()'>Khóa / mở khóa bằng PUK</button>`);
  acts.push(`<button class='btn-soft btn-sm' onclick='admShowReissue()'>Cấp lại thẻ</button>`);
  if(!revoked)acts.push(`<button class='btn-danger btn-sm' onclick='admShowRevoke()'>Thu hồi thẻ</button>`);
  const tx=admList(admDetail.walletTransactions).slice(0,10);
  const logs=admList(admDetail.auditLogs).slice(0,10);
  const txHtml=tx.length?tx.map(t=>`<tr><td class='nw'>${admTime(t.timestampSeconds)}</td><td>${escHtml(t.description||t.txType)}</td><td class='num nw'>${(t.balanceAfter>=t.balanceBefore?'+':'-')+admMoney(Math.abs(t.amount))}</td><td class='num nw'>${admMoney(t.balanceAfter)}</td></tr>`).join(''):`<tr><td colspan='4' class='adm-empty'>Chưa có giao dịch.</td></tr>`;
  const logHtml=logs.length?logs.map(l=>`<tr><td class='nw'>${admTime(l.timestampSeconds)}</td><td>${escHtml(admActionLabel(l.actionType))}<div class='cell-sub'>${escHtml(l.description)}</div></td><td>${escHtml(l.actor)}<div class='cell-sub'>${escHtml(admActorRole(l.actorRole))}</div></td></tr>`).join(''):`<tr><td colspan='3' class='adm-empty'>Chưa có hoạt động.</td></tr>`;
  const html=`<div class='adm-kv'>${kv('Mã sinh viên',escHtml(c.studentId))}${kv('Họ tên',escHtml(c.fullName))}${kv('Ngày sinh',escHtml(c.dob))}${kv('Lớp',escHtml(c.className))}${kv('Khoa',escHtml(c.department))}${kv('Trạng thái',admStatus(st))}${kv('Số dư ví',admMoney(c.walletBalance))}${kv('Điểm rèn luyện',c.trainingScore)}${kv('Số buổi điểm danh',c.attendanceCount)}${kv('Serial thẻ',escHtml(c.cardSerial||'--'))}${kv('Ngày phát hành',admTime(c.issuedAt))}${kv('Hết hạn',admTime(c.expiresAt))}</div>`
    +(revoked&&c.revokeReason?admNote('Lý do thu hồi: '+c.revokeReason,'bad'):'')
    +(c.mustChangePin?admNote('Sinh viên chưa đổi PIN mặc định.','info'):'')
    +`<div class='adm-actions'>${acts.join('')}</div><div id='admAction' class='adm-action'></div>`
    +`<div class='adm-sec'>Giao dịch ví gần đây</div><div class='table-wrap'><table><thead><tr><th>Thời gian</th><th>Nội dung</th><th class='num'>Số tiền</th><th class='num'>Số dư sau</th></tr></thead><tbody>${txHtml}</tbody></table></div>`
    +`<div class='adm-sec'>Nhật ký thẻ</div><div class='table-wrap'><table><thead><tr><th>Thời gian</th><th>Hoạt động</th><th>Người thực hiện</th></tr></thead><tbody>${logHtml}</tbody></table></div>`;
  admOpenModal('Thẻ '+c.studentId+' – '+c.fullName,html);
}
function admSetAction(html){const el=document.getElementById('admAction');if(el){el.innerHTML=html;el.scrollIntoView({block:'nearest'});}}
function admActionMsg(text,ok){const el=document.getElementById('admActionMsg');if(el)el.innerHTML=admNote(text,ok?'ok':'bad');return false;}
async function admAfter(res,okMsg){
  if(!admSucceeded(res)){admActionMsg(admMsg(res,'Thao tác thất bại.'),false);return false;}
  const sid=admDetail?admDetail.card.studentId:'';
  admToast((res.data&&res.data.message)||okMsg,true);
  await admLoadCards();if(sid)await admOpenCard(sid);return true;
}
function admShowEdit(){
  const c=admDetail.card;admEditAvatarB64='';
  admSetAction(`<h4>Sửa thông tin thẻ</h4><div class='panel-sub'>Thông tin được ghi lại lên chip bằng PUK riêng của thẻ do máy chủ giữ; bạn chỉ cần nhập lại mật khẩu quản trị. Thẻ phải đang ở trên đầu đọc (thẻ ảo được tự đặt lên).</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Họ và tên<input id='admEditName' class='ctl' maxlength='60' value='${escHtml(c.fullName)}'/></label>
  <label class='field'>Ngày sinh<input id='admEditDob' class='ctl' ${admDobAttrs()} value='${admDobToIso(c.dob)}'/></label>
  <label class='field'>Lớp<input id='admEditClass' class='ctl' maxlength='30' value='${escHtml(c.className)}'/></label>
  <label class='field'>Email nhận mã đặt lại PIN<input id='admEditEmail' class='ctl' type='email' maxlength='120' value='${escHtml(c.email||'')}'/></label>
  <label class='field'>Khoa<select id='admEditDept' class='ctl'>${admDeptOptions(c.department)}</select></label>
  <label class='field'>Điểm rèn luyện (0-100)<input id='admEditScore' class='ctl' type='number' min='0' max='100' value='${Number(c.trainingScore||0)}'/></label>
  <label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admEditPass' class='ctl' type='password' autocomplete='current-password'/></label>
  <label class='field full'>Ảnh thẻ mới (không bắt buộc)<input type='file' accept='image/*' onchange='admPickEditAvatar(this)'/></label></div>
  <img id='admEditAvatar' class='adm-avatar adm-avatar-sm' alt='' style='display:none;'/>
  <div class='adm-act-row'><button class='btn-primary' onclick='admDoEdit(this)'>Lưu thay đổi</button></div><div id='admActionMsg'></div>`);
}
async function admPickEditAvatar(input){
  admEditAvatarB64='';const f=input.files&&input.files[0];if(!f)return;
  try{const r=await admEncodeAvatar(await admLoadImage(f));admEditAvatarB64=r.b64;const img=document.getElementById('admEditAvatar');img.src=r.dataUrl;img.style.display='block';}
  catch(e){admActionMsg('Không đọc được ảnh đã chọn.',false);}
}
async function admDoEdit(btn){
  const c=admDetail.card;const name=admVal('admEditName');const dobIso=admVal('admEditDob');const score=Number(admVal('admEditScore'));const pass=document.getElementById('admEditPass').value;
  if(name.length<2)return admActionMsg('Vui lòng nhập họ tên.',false);
  const dobErr=admDobError(dobIso);if(dobErr)return admActionMsg(dobErr,false);const dob=admIsoToDob(dobIso);
  if(!(Number.isInteger(score)&&score>=0&&score<=100))return admActionMsg('Điểm rèn luyện phải từ 0 đến 100.',false);
  if(!pass)return admActionMsg('Nhập mật khẩu quản trị để xác nhận.',false);
  const res=await admBusy(btn,()=>admPost('/api/admin/cards/update',{studentId:c.studentId,fullName:name,dob:dob,className:admVal('admEditClass'),department:admVal('admEditDept'),trainingScore:score,email:admVal('admEditEmail'),avatarBase64:admEditAvatarB64,adminPassword:pass}));
  await admAfter(res,'Đã cập nhật thông tin thẻ '+c.studentId+'.');
}
function admShowPuk(){
  const c=admDetail.card;const expired=c.cardStatus==='EXPIRED';
  admSetAction(`<h4>Khóa / mở khóa bằng PUK</h4><div class='panel-sub'>Mở khóa thẻ giữ nguyên PIN Thẻ SV và PIN Ví của sinh viên. "Mở khóa riêng ví" chỉ mở ví. Sinh viên quên PIN tự đặt lại trên app bằng thẻ + mã OTP gửi về email. Máy chủ tự dùng PUK riêng của thẻ; bạn chỉ cần nhập lại mật khẩu quản trị.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admPukPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
  <div class='adm-act-row'><button class='btn-danger' onclick="admDoPuk(this,'LOCK')">Khóa thẻ</button><button class='btn-primary' onclick="admDoPuk(this,'UNBLOCK')">Mở khóa thẻ</button>${expired?'':`<button class='btn-soft' onclick="admDoPuk(this,'UNLOCK_WALLET')">Mở khóa riêng ví</button>`}</div><div id='admActionMsg'></div>`);
}
async function admDoPuk(btn,action){
  const c=admDetail.card;const pass=document.getElementById('admPukPass').value;
  if(!pass)return admActionMsg('Nhập mật khẩu quản trị để xác nhận.',false);
  if(action==='LOCK'&&!confirm('Khóa thẻ '+c.studentId+'? Sinh viên sẽ không dùng được thẻ cho đến khi mở khóa.'))return;
  const res=await admBusy(btn,()=>admPost('/api/admin/cards/puk',{studentId:c.studentId,adminPassword:pass,action:action}));
  await admAfter(res,'Đã thực hiện.');
}
function admShowReissue(){
  const c=admDetail.card;
  admSetAction(`<h4>Cấp lại thẻ</h4><div class='panel-sub'>Ghi hồ sơ của ${escHtml(c.studentId)} lên thẻ trắng đang ở trên đầu đọc PC/SC (hoặc thẻ ảo mới). Serial, khóa RSA và mã PUK được tạo mới; số dư và lịch sử được giữ nguyên. Thẻ cũ không còn dùng được nên cần xác nhận bằng mật khẩu quản trị.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admActPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
  <div class='adm-act-row'><button class='btn-primary' onclick='admDoReissue(this)'>Cấp lại thẻ</button></div><div id='admActionMsg'></div>`);
}
async function admDoReissue(btn){
  const c=admDetail.card;
  if(!confirm('Cấp lại thẻ cho '+c.studentId+'? Thẻ cũ sẽ bị vô hiệu.'))return;
  const pass=document.getElementById('admActPass').value;
  if(!pass){admToast('Nhập mật khẩu quản trị để xác nhận.',false);return;}
  const res=await admBusy(btn,()=>admPost('/api/admin/cards/reissue',{studentId:c.studentId,adminPassword:pass}));
  await admAfter(res,'Đã cấp lại thẻ cho '+c.studentId+'.');
}
function admShowRevoke(){
  admSetAction(`<h4>Thu hồi thẻ</h4><div class='panel-sub'>Thẻ bị thu hồi không dùng được để đăng nhập, thanh toán hay điểm danh. Thao tác không hoàn tác được nên cần xác nhận bằng mật khẩu quản trị.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Lý do<select id='admRevokeReason' class='ctl'>${ADM_REASONS.map(r=>`<option>${escHtml(r)}</option>`).join('')}</select></label><label class='field'>Mật khẩu quản trị của bạn (xác nhận)<input id='admActPass' class='ctl' type='password' autocomplete='current-password'/></label></div>
  <div class='adm-act-row'><button class='btn-danger' onclick='admDoRevoke(this)'>Xác nhận thu hồi</button></div><div id='admActionMsg'></div>`);
}
async function admDoRevoke(btn){
  const c=admDetail.card;const reason=admVal('admRevokeReason');const pass=document.getElementById('admActPass').value;
  if(!pass){admToast('Nhập mật khẩu quản trị để xác nhận.',false);return;}
  if(!confirm('Thu hồi thẻ '+c.studentId+' với lý do "'+reason+'"?'))return;
  const res=await admBusy(btn,()=>admPost('/api/cards/revoke',{studentId:c.studentId,reason:reason,adminPassword:pass}));
  await admAfter(res,'Đã thu hồi thẻ '+c.studentId+'.');
}

/* ---------- Xác thực QR ---------- */
/* ---------- QR thanh toán của đơn vị thu ---------- */
async function admOpenMerchantQr(){
  admOpenModal('QR thanh toán ví',`<div class='panel-sub'>In hoặc hiển thị mã này tại điểm thu tiền. Sinh viên quét bằng ứng dụng, xác nhận và nhập PIN Ví; tiền trừ vào số dư tài khoản, không cần áp thẻ. Để trống số tiền nếu muốn sinh viên tự nhập.</div><div id='admPayForm'>${admNote('Đang tải danh mục đơn vị thu...','ok')}</div><div id='admPayResult'></div>`);
  const res=await admJson('/api/wallet/merchant-qr');
  const list=admList(res.data,'merchants');const form=document.getElementById('admPayForm');
  if(!res.ok||!list.length){form.innerHTML=admNote(admMsg(res,'Không tải được danh mục đơn vị thu.'),'bad');return;}
  form.innerHTML=`<div class='adm-grid' style='margin-top:10px;'><label class='field'>Đơn vị thu<select id='admPayCode' class='ctl'>${list.map(m=>`<option value='${escHtml(m.code)}'>${escHtml(m.name)}</option>`).join('')}</select></label>
  <label class='field'>Số tiền (đ, để trống nếu sinh viên tự nhập)<input id='admPayAmount' class='ctl' type='number' min='1000' max='10000000' step='1000'/></label>
  <label class='field full'>Nội dung<input id='admPayNote' class='ctl' maxlength='120'/></label></div>
  <div class='adm-act-row'><button class='btn-primary' onclick='admDoMerchantQr(this)'>Tạo mã QR</button></div>`;
}
async function admDoMerchantQr(btn){
  const out=document.getElementById('admPayResult');const amount=admVal('admPayAmount');
  const q='code='+encodeURIComponent(admVal('admPayCode'))+'&amount='+encodeURIComponent(amount||'')+'&note='+encodeURIComponent(admVal('admPayNote')||'');
  const res=await admBusy(btn,()=>admJson('/api/wallet/merchant-qr?'+q));
  const d=res.data||{};
  if(!res.ok||!d.svg){out.innerHTML=admNote(admMsg(res,'Không tạo được mã QR.'),'bad');return;}
  out.innerHTML=`<div style='display:flex;justify-content:center;margin-top:12px;'>${d.svg}</div><div class='panel-sub' style='word-break:break-all;text-align:center;'>${escHtml(d.payload)}</div>`;
}

/* ---------- Máy POS ---------- */
const ADM_POS_ST={WAITING:['Đang chờ thẻ','adm-st-wait'],PAID:['Đã thu','adm-st-ok'],CANCELLED:['Đã hủy','adm-st-warn'],EXPIRED:['Hết hạn','adm-st-warn'],REJECTED:['Bị từ chối','adm-st-bad'],UNKNOWN:['Chưa rõ kết quả','adm-st-bad']};
let admPosTimer=null;
/* Staff put one charge on the POS. The student places the card on it and types the wallet PIN there; staff never see the PIN. */
async function admOpenPos(){
  admOpenModal('Thu bằng thẻ (máy POS)',`<div class='panel-sub'>Đặt số tiền cần thu lên máy POS. Sinh viên đặt thẻ lên máy POS và tự nhập PIN Ví trên máy; tiền trừ trên chip, máy chủ chỉ ghi nhận khi biên lai ký bằng khóa ví đã đăng ký của thẻ. Mỗi khoản thu dùng một lần và hết hạn sau 2 phút.</div><div id='admPosForm'>${admNote('Đang tải danh mục đơn vị thu...','ok')}</div><div id='admPosBox'></div>`);
  const res=await admJson('/api/wallet/merchant-qr');
  const list=admList(res.data,'merchants');const form=document.getElementById('admPosForm');
  if(!form)return;
  if(!res.ok||!list.length){form.innerHTML=admNote(admMsg(res,'Không tải được danh mục đơn vị thu.'),'bad');return;}
  form.innerHTML=`<div class='adm-grid' style='margin-top:10px;'><label class='field'>Đơn vị thu<select id='admPosCode' class='ctl'>${list.map(m=>`<option value='${escHtml(m.code)}'>${escHtml(m.name)}</option>`).join('')}</select></label>
  <label class='field'>Số tiền (đ)<input id='admPosAmount' class='ctl' type='number' min='1000' max='10000000' step='1000'/></label>
  <label class='field full'>Nội dung<input id='admPosNote' class='ctl' maxlength='120'/></label></div>
  <div class='adm-act-row'><button class='btn-primary' id='admPosStartBtn' onclick='admPosStart(this)'>Đặt lên máy POS</button></div>`;
  await admPosRefresh();
  clearInterval(admPosTimer);
  admPosTimer=setInterval(()=>{const m=document.getElementById('admModal');
    if(!document.getElementById('admPosBox')||!m||m.style.display==='none'){clearInterval(admPosTimer);admPosTimer=null;return;}
    admPosRefresh();},1500);
}
function admPosRender(c,cardSlot){
  const box=document.getElementById('admPosBox');if(!box)return;
  const btn=document.getElementById('admPosStartBtn');if(btn)btn.disabled=!!c&&c.status==='WAITING';
  if(!c){box.innerHTML=admNote('Máy POS đang trống.','ok');return;}
  const st=ADM_POS_ST[c.status]||[c.status,'adm-st-wait'];
  const where=c.status!=='WAITING'?'':cardSlot==='POS'||cardSlot==='PHYSICAL'?'Thẻ đã đặt lên máy, chờ sinh viên nhập PIN Ví.':'Chờ sinh viên đặt thẻ lên máy POS.';
  let rows=`<tr><td>Mã khoản thu</td><td>${escHtml(c.id)}</td></tr><tr><td>Đơn vị thu</td><td>${escHtml(c.merchantName)}</td></tr>
    <tr><td>Số tiền</td><td><b>${admMoney(c.amount)}</b></td></tr>${c.note?`<tr><td>Nội dung</td><td>${escHtml(c.note)}</td></tr>`:''}
    <tr><td>Trạng thái</td><td><span class='adm-st ${st[1]}'>${escHtml(st[0])}</span>${c.status==='WAITING'?' · còn '+escHtml(c.expiresInSeconds)+' giây':''}</td></tr>
    <tr><td>Người đặt</td><td>${escHtml(c.createdBy)}</td></tr>`;
  if(c.status==='PAID')rows+=`<tr><td>Sinh viên</td><td>${escHtml(c.studentId)}</td></tr><tr><td>Mã giao dịch</td><td>${escHtml(c.txRef)}</td></tr>`;
  box.innerHTML=`<table style='margin-top:12px;'><tbody>${rows}</tbody></table>`
    +(where?admNote(where,'ok'):'')+(c.message?admNote(c.message,c.status==='PAID'?'ok':'bad'):'')
    +(c.status==='WAITING'?`<div class='adm-act-row'><button class='btn-soft' onclick="admPosCancel(this,'${escHtml(c.id)}')">Hủy khoản thu</button></div>`:'');
}
async function admPosRefresh(){
  const res=await admJson('/api/wallet/pos-charge');
  const box=document.getElementById('admPosBox');if(!box)return;
  if(!res.ok){box.innerHTML=admNote(admMsg(res,'Không đọc được máy POS.'),'bad');return;}
  admPosRender(res.data.charge,res.data.cardSlot);
}
async function admPosStart(btn){
  const amount=Number(admVal('admPosAmount'));
  if(!Number.isInteger(amount)||amount<1000||amount>10000000||amount%1000){admToast('Số tiền phải là bội số 1.000 đ trong khoảng 1.000 - 10.000.000 đ.',false);return;}
  const res=await admBusy(btn,()=>admPost('/api/wallet/pos-charge',{action:'START',merchantCode:admVal('admPosCode'),amount,note:admVal('admPosNote')}));
  admToast(admMsg(res,'Đã đặt khoản thu lên máy POS.'),admSucceeded(res));
  if(res.ok)admPosRender(res.data.charge,'');else await admPosRefresh();
}
async function admPosCancel(btn,id){
  const res=await admBusy(btn,()=>admPost('/api/wallet/pos-charge',{action:'CANCEL',chargeId:id}));
  admToast(admMsg(res,'Đã hủy khoản thu.'),admSucceeded(res));
  await admPosRefresh();
}

/* ---------- Phát hành thẻ ---------- */
const ADM_REFUND_ST={PAID:['Cần hoàn tiền','adm-st-warn'],REFUNDING:['Đang hoàn tiền','adm-st-wait'],REFUNDED:['Đã hoàn tiền','adm-st-ok']};
/* Paid top-ups whose card was revoked, expired or deleted. Staff send the money back at the bank, then record it here. */
async function admOpenRefunds(){
  admOpenModal('Hoàn tiền nạp',admNote('Đang tải...','ok'));
  await admLoadRefunds();
}
async function admLoadRefunds(msg,ok){
  const res=await admJson('/api/admin/refunds');
  const body=document.getElementById('admModalBody');
  if(!body)return;
  if(!res.ok){body.innerHTML=admNote(admMsg(res),'bad');return;}
  const rows=admList(res.data,'refunds').map(r=>{
    const st=ADM_REFUND_ST[r.status]||[r.status,'adm-st-wait'];
    const id=escHtml(r.orderId);
    let act=`${escHtml(r.refundRef)}<br>${admTime(r.refundedAt)}<br>${escHtml(r.refundedBy)}`;
    if(r.status==='PAID')act=`<button class='btn-primary btn-sm' onclick="admDoRefund(this,'START','${id}')">Giữ để hoàn tiền</button>`;
    if(r.status==='REFUNDING')act=`<input class='ctl' id='admRef_${id}' maxlength='40' autocomplete='off' placeholder='Mã giao dịch chuyển trả'>
      <div class='adm-act-row'><button class='btn-primary btn-sm' onclick="admDoRefund(this,'COMPLETE','${id}')">Đã chuyển trả</button>
      <button class='btn-soft btn-sm' onclick="admDoRefund(this,'CANCEL','${id}')">Hủy hoàn tiền</button></div>`;
    return `<tr><td>${escHtml(r.studentId)}<br>${escHtml(r.fullName)}</td><td>${admMoney(r.amount)}</td><td>${admTime(r.paidAt)}<br>Mã SePay: ${escHtml(r.bankTxnId)}<br>Lệnh: ${id}</td><td><span class='adm-st ${st[1]}'>${st[0]}</span></td><td>${act}</td></tr>`;
  }).join('');
  body.innerHTML=`${msg?admNote(msg,ok?'ok':'bad'):''}<div class='panel-sub'>Khoản nạp đã nhận tiền nhưng thẻ đã thu hồi hoặc hết hạn. Bấm Giữ để hoàn tiền, chuyển trả về đúng tài khoản đã gửi (tìm trong sao kê theo mã SePay), rồi nhập mã giao dịch chuyển trả. Máy chủ không tự chuyển tiền. Nếu sinh viên muốn cấp lại thẻ thì không cần hoàn, tiền vẫn nằm trong số dư tài khoản.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Mật khẩu của bạn (xác nhận)<input id='admRefundPw' class='ctl' type='password' autocomplete='current-password'/></label></div><div id='admActionMsg'></div>
  ${rows?`<div class='table-wrap'><table><thead><tr><th>Sinh viên</th><th>Số tiền</th><th>Đã nhận</th><th>Trạng thái</th><th>Xử lý</th></tr></thead><tbody>${rows}</tbody></table></div>`:admNote('Không có khoản nào cần hoàn tiền.','ok')}`;
}
async function admDoRefund(btn,action,orderId){
  const adminPassword=document.getElementById('admRefundPw').value;
  if(!adminPassword)return admActionMsg('Hãy nhập mật khẩu của bạn.',false);
  const bankRef=action==='COMPLETE'?admVal('admRef_'+orderId):'';
  if(action==='COMPLETE'&&!bankRef)return admActionMsg('Hãy nhập mã giao dịch chuyển trả.',false);
  if(action==='CANCEL'&&!confirm('Chỉ hủy khi bạn CHƯA chuyển trả tiền. Sau khi hủy, khoản này trở lại số dư tài khoản. Hủy hoàn tiền?'))return;
  await admBusy(btn,async()=>{
    const res=await admPost('/api/admin/refunds',{action,orderId,bankRef,adminPassword});
    if(admSucceeded(res))await admLoadRefunds(admMsg(res),true);else admActionMsg(admMsg(res),false);
  });
}
/* ---------- Giao dịch ngân hàng ---------- */
const BANK_ST={AWAITING_PAYMENT:['Chờ chuyển khoản','adm-st-wait'],PAID:['Đã vào tài khoản','adm-st-ok'],APPLYING:['Đang nạp vào thẻ','adm-st-warn'],APPLIED:['Đã nạp vào thẻ','adm-st-ok'],UNKNOWN:['Đang đối soát','adm-st-bad'],EXPIRED:['Hết hạn','adm-st-wait'],REFUNDING:['Đang hoàn tiền','adm-st-warn'],REFUNDED:['Đã hoàn tiền','adm-st-ok']};
const BANK_WHY={AMOUNT_MISMATCH:'Sai số tiền',ALREADY_PAID:'Chuyển lần hai',TXN_ALREADY_USED:'Giao dịch đã dùng cho lệnh khác',INVOICE_CLOSED:'Đơn thu đã hủy'};
let bankTransfers=[];
let bankLoadSeq=0;
async function admLoadBank(){
  const seq=++bankLoadSeq;
  const res=await admJson('/api/admin/bank-transactions?status='+encodeURIComponent(admVal('bankFilter'))+'&q='+encodeURIComponent(admVal('bankSearch')));
  if(seq!==bankLoadSeq||!staffToken)return;
  if(!res.ok){admToast(admMsg(res,'Không tải được giao dịch ngân hàng.'),false);return;}
  const d=res.data;const orders=admList(d,'orders');bankTransfers=admList(d,'transfers');
  document.getElementById('bankOpen').textContent=d.openTransfers;
  document.getElementById('bankWaiting').textContent=admMoney(d.waitingAmount);
  document.getElementById('bankUnknown').textContent=d.unknownCount;
  document.getElementById('bankTransfersBody').innerHTML=bankTransfers.length?bankTransfers.map((t,i)=>{
    const act=t.handledAt?`<span class='adm-st adm-st-ok'>${t.handledRef?'Đã chuyển trả':'Đã xử lý'}</span><div class='cell-sub'>${escHtml([t.handledRef,t.handledNote].filter(Boolean).join(' · '))}</div><div class='cell-sub'>${escHtml(t.handledBy)} · ${admTime(t.handledAt)}</div>`
      :`<button class='btn-primary btn-sm' onclick='admOpenTransfer(${i})'>Xử lý</button>`;
    return `<tr><td class='nw'>${admTime(t.recordedAt)}<div class='cell-sub'>Mã SePay: ${escHtml(t.txnId)}</div></td><td>${escHtml(t.studentId||'--')} ${escHtml(t.fullName)}<div class='cell-sub'>Lệnh: ${escHtml(t.orderId)}</div></td><td class='num nw'>${admMoney(t.amount)}<div class='cell-sub'>Lệnh: ${admMoney(t.orderAmount)}</div></td><td>${escHtml(BANK_WHY[t.outcome]||t.outcome)}</td><td>${act}</td></tr>`;
  }).join(''):"<tr><td colspan='5' class='adm-empty'>Không có khoản chuyển nào cần xử lý.</td></tr>";
  document.getElementById('bankOrdersBody').innerHTML=orders.length?orders.map(o=>{
    const st=o.payee&&o.status==='PAID'?['Đã thanh toán','adm-st-ok']:(BANK_ST[o.status]||[o.status,'adm-st-wait']);
    return `<tr><td class='nw'>${admTime(o.createdAt)}<div class='cell-sub'>${escHtml(o.orderId)}</div></td><td>${escHtml(o.studentId)}<div class='cell-sub'>${escHtml(o.fullName)}</div></td><td>${o.payee?'Thanh toán: '+escHtml(o.payee):'Nạp tiền'}${o.sandbox?"<div class='cell-sub'>Tiền thử nghiệm</div>":''}</td><td class='num nw'>${admMoney(o.amount)}</td><td><span class='adm-st ${st[1]}'>${escHtml(st[0])}</span></td><td class='nw'>${admTime(o.paidAt)}${o.bankTxnId&&!o.sandbox?`<div class='cell-sub'>Mã SePay: ${escHtml(o.bankTxnId)}</div>`:''}</td></tr>`;
  }).join(''):"<tr><td colspan='6' class='adm-empty'>Không có lệnh nào khớp bộ lọc.</td></tr>";
  document.getElementById('bankOrdersMeta').textContent=d.matchingOrders>orders.length?'Đang hiện '+orders.length+' lệnh mới nhất trong '+d.matchingOrders+' lệnh. Hãy tìm hoặc lọc để thấy lệnh cũ hơn.':d.matchingOrders+' lệnh';
}
/* ---------- Đơn thu theo sinh viên ---------- */
let feeRows=[];
let feeLoadSeq=0;
let feeDraft=null;
function feeDate(iso){const p=String(iso||'').split('-');return p.length===3?p[2]+'/'+p[1]+'/'+p[0]:'--';}
function feeStatus(f){return f.overdue?['Quá hạn','adm-st-bad']:({OPEN:['Chưa nộp','adm-st-warn'],PAID:['Đã nộp','adm-st-ok'],CANCELLED:['Đã hủy','adm-st-wait']}[f.status]||[f.status,'adm-st-wait']);}
async function admLoadFees(){
  const seq=++feeLoadSeq;
  const res=await admJson('/api/admin/invoices?status='+encodeURIComponent(admVal('feeFilter'))+'&q='+encodeURIComponent(admVal('feeSearch')));
  if(seq!==feeLoadSeq||!staffToken)return;
  if(!res.ok){admToast(admMsg(res,'Không tải được đơn thu.'),false);return;}
  const d=res.data;feeRows=admList(d,'invoices');
  document.getElementById('feeOpenLbl').textContent='Chưa nộp · '+d.openCount+' đơn';
  document.getElementById('feeOpen').textContent=admMoney(d.openAmount);
  document.getElementById('feeOverdue').textContent=d.overdueCount+' đơn';
  document.getElementById('feePaidLbl').textContent='Đã nộp · '+d.paidCount+' đơn';
  document.getElementById('feePaid').textContent=admMoney(d.paidAmount);
  document.getElementById('feeBody').innerHTML=feeRows.length?feeRows.map((f,i)=>{
    const st=feeStatus(f);
    const paid=f.status==='PAID'?`${admTime(f.paidAt)}<div class='cell-sub'>${f.method==='BANK'?'Chuyển khoản':'Số dư tài khoản'} · ${escHtml(f.paidRef)}</div>`
      :(f.status==='OPEN'?`<button class='btn-soft btn-sm' onclick='admCancelFee(this,${i})'>Hủy đơn</button>`:'--');
    return `<tr><td>${escHtml(f.studentId)}<div class='cell-sub'>${escHtml([f.fullName,f.className].filter(Boolean).join(' · '))}</div></td><td>${escHtml(f.title)}<div class='cell-sub'>${escHtml(f.createdBy)} tạo ${admTime(f.createdAt)}</div></td><td class='num nw'>${admMoney(f.amount)}</td><td class='nw'>${feeDate(f.dueDate)}</td><td><span class='adm-st ${st[1]}'>${escHtml(st[0])}</span></td><td>${paid}</td></tr>`;
  }).join(''):"<tr><td colspan='6' class='adm-empty'>Chưa có đơn thu nào khớp bộ lọc.</td></tr>";
  document.getElementById('feeMeta').textContent=d.matching>feeRows.length?'Đang hiện '+feeRows.length+' đơn mới nhất trong '+d.matching+' đơn. Hãy tìm hoặc lọc để thấy đơn cũ hơn.':d.matching+' đơn';
}
async function admCancelFee(btn,i){
  const f=feeRows[i];
  if(!confirm('Hủy đơn "'+f.title+'" '+admMoney(f.amount)+' của '+f.studentId+'?'))return;
  const res=await admBusy(btn,()=>admPost('/api/admin/invoices',{action:'CANCEL',invoiceId:f.id}));
  admToast(admMsg(res),admSucceeded(res));await admLoadFees();
}
function admOpenFee(many){
  const today=new Date();const due=new Date(today.getFullYear(),today.getMonth(),today.getDate()+30);
  const who=many
    ?`<label class='field full'>Danh sách, mỗi dòng một sinh viên: mã sinh viên rồi số tiền. Có thể dán thẳng hai cột từ Excel.<textarea id='feeLines' class='ctl' rows='9' style='height:auto;font-family:monospace;' placeholder='CT070101  12.500.000&#10;CT070102  11.800.000'></textarea></label>`
    :`<label class='field'>Mã sinh viên<input id='feeSid' class='ctl' maxlength='20' autocomplete='off'/></label><label class='field'>Số tiền (đ)<input id='feeAmount' class='ctl' maxlength='16' inputmode='numeric' autocomplete='off' placeholder='12.500.000'/></label>`;
  admOpenModal(many?'Tạo đơn thu theo danh sách':'Tạo đơn thu',`<div id='feeForm'><div class='adm-grid'>
    <label class='field'>Nội dung thu<input id='feeTitle' class='ctl' maxlength='100' placeholder='Học phí HK1 2026-2027'/></label>
    <label class='field'>Hạn nộp<input id='feeDue' class='ctl' type='date' min='${admIsoDate(today)}' value='${admIsoDate(due)}'/></label>${who}</div>
    <div class='adm-act-row'><button class='btn-primary' onclick='admCheckFee(this,${many})'>Kiểm tra</button></div></div><div id='feeResult'></div>`);
}
async function admCheckFee(btn,many){
  const lines=many?document.getElementById('feeLines').value:admVal('feeSid').replace(/[^A-Za-z0-9_-]/g,'')+' '+admVal('feeAmount');
  feeDraft={title:admVal('feeTitle'),dueDate:admVal('feeDue'),lines};
  const res=await admBusy(btn,()=>admPost('/api/admin/invoices',{action:'PREVIEW',...feeDraft}));
  const out=document.getElementById('feeResult');if(!out)return;
  if(!admSucceeded(res)){
    out.innerHTML=admNote(admMsg(res),'bad')+admList(res.data,'errors').map(e=>`<div class='cell-sub'>${escHtml(e)}</div>`).join('');return;
  }
  const rows=admList(res.data,'lines');
  document.getElementById('feeForm').style.display='none';
  out.innerHTML=`<div class='panel-sub'><b>${escHtml(feeDraft.title)}</b> · hạn nộp ${feeDate(feeDraft.dueDate)} · ${rows.length} sinh viên · tổng <b>${admMoney(res.data.total)}</b></div>
    <div class='table-wrap' style='max-height:320px;overflow:auto;margin-top:10px;'><table><thead><tr><th>Mã SV</th><th>Họ tên</th><th>Lớp</th><th class='num'>Số tiền</th></tr></thead><tbody>${rows.map(l=>`<tr><td>${escHtml(l.studentId)}</td><td>${escHtml(l.fullName)}</td><td>${escHtml(l.className)}</td><td class='num nw'>${admMoney(l.amount)}</td></tr>`).join('')}</tbody></table></div>
    <div class='adm-act-row'><button class='btn-primary' onclick='admCreateFee(this)'>Tạo ${rows.length} đơn</button><button class='btn-soft' onclick='admEditFee()'>Sửa lại</button></div><div id='feeMsg'></div>`;
}
function admEditFee(){document.getElementById('feeForm').style.display='';document.getElementById('feeResult').innerHTML='';}
async function admCreateFee(btn){
  const res=await admBusy(btn,()=>admPost('/api/admin/invoices',{action:'CREATE',...feeDraft}));
  if(!admSucceeded(res)){const m=document.getElementById('feeMsg');if(m)m.innerHTML=admNote([admMsg(res),...admList(res.data,'errors')].join(' '),'bad');return;}
  admCloseModal();admToast(admMsg(res),true);await admLoadFees();
}
function admOpenTransfer(i){
  const t=bankTransfers[i];
  admOpenModal('Xử lý khoản chuyển lệch',`<div class='panel-sub'>${escHtml(BANK_WHY[t.outcome]||t.outcome)}: nhận <b>${admMoney(t.amount)}</b> cho lệnh ${escHtml(t.orderId)} (${admMoney(t.orderAmount)}) của ${escHtml(t.studentId||'--')} ${escHtml(t.fullName)}. Tìm tài khoản đã gửi trong sao kê theo mã SePay ${escHtml(t.txnId)}.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Cách xử lý<select id='bankWay' class='ctl' onchange="document.getElementById('bankRefField').style.display=this.value==='RETURNED'?'':'none'"><option value='RETURNED'>Đã chuyển trả người gửi</option><option value='OTHER'>Cách khác (ghi rõ)</option></select></label>
  <label class='field' id='bankRefField'>Mã giao dịch chuyển trả<input id='bankRef' class='ctl' maxlength='40' autocomplete='off'/></label>
  <label class='field full'>Ghi chú<input id='bankNote' class='ctl' maxlength='200' placeholder='Bắt buộc khi chọn Cách khác'/></label>
  <label class='field'>Mật khẩu của bạn (xác nhận)<input id='bankPw' class='ctl' type='password' autocomplete='current-password'/></label></div>
  <div class='adm-act-row'><button class='btn-primary' onclick='admDoTransfer(this,${i})'>Đánh dấu đã xử lý</button></div><div id='admActionMsg'></div>`);
}
async function admDoTransfer(btn,i){
  const way=admVal('bankWay'),bankRef=admVal('bankRef'),note=admVal('bankNote');const adminPassword=document.getElementById('bankPw').value;
  if(way==='RETURNED'&&!bankRef)return admActionMsg('Hãy nhập mã giao dịch chuyển trả.',false);
  if(way==='OTHER'&&note.length<5)return admActionMsg('Hãy ghi rõ cách đã xử lý.',false);
  if(!adminPassword)return admActionMsg('Hãy nhập mật khẩu của bạn.',false);
  await admBusy(btn,async()=>{
    const res=await admPost('/api/admin/bank-transactions',{txnId:bankTransfers[i].txnId,way,bankRef,note,adminPassword});
    if(!admSucceeded(res)){admActionMsg(admMsg(res),false);return;}
    admCloseModal();admToast(admMsg(res),true);await admLoadBank();
  });
}
function admInitials(name){const w=String(name||'').trim().split(' ').filter(Boolean);if(!w.length)return '?';return ((w.length>1?w[0][0]:'')+w[w.length-1][0]).toUpperCase();}
function admPlaceholderCanvas(name){
  const cv=document.createElement('canvas');cv.width=160;cv.height=160;const g=cv.getContext('2d');
  g.fillStyle='#1d4ed8';g.fillRect(0,0,160,160);g.fillStyle='#fff';g.font='600 60px system-ui,sans-serif';g.textAlign='center';g.textBaseline='middle';g.fillText(admInitials(name),80,84);
  return cv;
}
function admLoadImage(file){return new Promise((ok,bad)=>{const u=URL.createObjectURL(file);const i=new Image();i.onload=()=>{URL.revokeObjectURL(u);ok(i);};i.onerror=()=>{URL.revokeObjectURL(u);bad(new Error('image'));};i.src=u;});}
function admB64Bytes(b64){const pad=b64.endsWith('==')?2:(b64.endsWith('=')?1:0);return Math.floor(b64.length*3/4)-pad;}
async function admEncodeAvatar(src){
  const sw=src.naturalWidth||src.width,sh=src.naturalHeight||src.height;const side=Math.min(sw,sh);
  for(const size of [192,160,128,96,72,56]){
    const cv=document.createElement('canvas');cv.width=size;cv.height=size;const g=cv.getContext('2d');
    g.fillStyle='#fff';g.fillRect(0,0,size,size);g.drawImage(src,(sw-side)/2,(sh-side)/2,side,side,0,0,size,size);
    for(const q of [0.85,0.7,0.55,0.4,0.3]){
      let url=cv.toDataURL('image/webp',q);if(!url.startsWith('data:image/webp'))url=cv.toDataURL('image/jpeg',q);
      const b64=url.split(',')[1]||'';
      if(b64&&admB64Bytes(b64)<=8192)return {b64:b64,dataUrl:url};
    }
  }
  throw new Error('Ảnh quá lớn');
}
async function admIssuePlaceholder(){
  if(admIssueHasPhoto)return;
  const r=await admEncodeAvatar(admPlaceholderCanvas(admVal('admIssueName')));
  admIssueAvatarB64=r.b64;const img=document.getElementById('admIssueAvatar');if(img)img.src=r.dataUrl;
}
async function admPickIssueAvatar(input){
  const f=input.files&&input.files[0];const hint=document.getElementById('admIssueAvatarHint');
  if(!f){admIssueHasPhoto=false;admIssuePlaceholder();return;}
  try{const r=await admEncodeAvatar(await admLoadImage(f));admIssueHasPhoto=true;admIssueAvatarB64=r.b64;document.getElementById('admIssueAvatar').src=r.dataUrl;hint.textContent='Ảnh đã nén: '+admB64Bytes(r.b64).toLocaleString('vi-VN')+' byte.';}
  catch(e){admIssueHasPhoto=false;input.value='';hint.textContent='Không đọc được ảnh, đang dùng ảnh chữ cái tên.';admIssuePlaceholder();}
}
function admResetIssue(){
  ['admIssueSid','admIssueName','admIssueDob','admIssueClass','admIssueEmail'].forEach(id=>{document.getElementById(id).value='';});
  document.getElementById('admIssueFile').value='';
  document.getElementById('admIssueResult').innerHTML='';admIssueHasPhoto=false;admIssuePlaceholder();
}
function admInitIssueForm(){const dobEl=document.getElementById('admIssueDob');if(dobEl){const b=admDobBounds();dobEl.min=b.min;dobEl.max=b.max;}const sel=document.getElementById('admIssueDept');if(sel&&!sel.options.length)sel.innerHTML=admDeptOptions('');if(!admIssueAvatarB64)admIssuePlaceholder();}
async function admDoIssue(btn){
  const out=document.getElementById('admIssueResult');const bad=t=>{out.innerHTML=admNote(t,'bad');};
  const sid=admVal('admIssueSid');const name=admVal('admIssueName');const dobIso=admVal('admIssueDob');const cls=admVal('admIssueClass');
  if(!/^[A-Za-z0-9_-]{4,20}$/.test(sid))return bad('Mã sinh viên dài 4-20 ký tự (chữ, số, _ hoặc -).');
  if(name.length<2)return bad('Vui lòng nhập họ tên.');
  const dobErr=admDobError(dobIso);if(dobErr)return bad(dobErr);const dob=admIsoToDob(dobIso);
  if(!cls)return bad('Vui lòng nhập lớp.');
  if(!admIssueAvatarB64)await admIssuePlaceholder();
  out.innerHTML=admNote('Đang tạo thẻ ảo mới...','info');
  const res=await admBusy(btn,()=>admPost('/api/admin/cards/issue',{studentId:sid,fullName:name,dob:dob,className:cls,department:admVal('admIssueDept'),email:admVal('admIssueEmail'),avatarBase64:admIssueAvatarB64,target:'VIRTUAL'}));
  if(!admSucceeded(res))return bad(admMsg(res,'Phát hành thẻ thất bại.'));
  out.innerHTML=admNote(admMsg(res,'Đã phát hành thẻ '+sid+'. PIN mặc định 123456, sinh viên phải đổi PIN ở lần đăng nhập đầu.'),'ok');
  admToast('Đã phát hành thẻ '+sid+'.',true);admLoadCards();
}

/* ---------- Nhật ký ---------- */
async function admLoadAudit(){
  const body=document.getElementById('admAuditBody');if(!body)return;
  const sid=admVal('admAuditSid');const limit=admVal('admAuditLimit')||'50';
  const res=await admJson('/api/audit-logs?limit='+encodeURIComponent(limit)+(sid?'&studentId='+encodeURIComponent(sid):''));
  if(!res.ok){body.innerHTML=`<tr><td colspan='5' class='adm-empty'>${escHtml(admMsg(res))}</td></tr>`;return;}
  const logs=admList(res.data,'logs');
  if(!logs.length){body.innerHTML=`<tr><td colspan='5' class='adm-empty'>Chưa có hoạt động nào.</td></tr>`;return;}
  body.innerHTML=logs.map(l=>`<tr><td class='nw'>${admTime(l.timestampSeconds)}</td><td>${escHtml(l.actor)}<div class='cell-sub'>${escHtml(admActorRole(l.actorRole))}</div></td><td class='nw'>${l.studentId?`<span class='code-pill'>${escHtml(l.studentId)}</span>`:'--'}</td><td>${escHtml(admActionLabel(l.actionType))}</td><td>${escHtml(l.description)}</td></tr>`).join('');
}

/* ---------- Đổi mật khẩu của chính mình ---------- */
let staffAccounts=[];
function staffDbTime(s){return s?admTime(Date.parse(s.replace(' ','T')+'Z')/1000):'Chưa đăng nhập';}
function staffRoleOptions(cur){return Object.keys(ROLE_LABELS).map(r=>`<option value='${r}' ${r===cur?'selected':''}>${escHtml(ROLE_LABELS[r])}</option>`).join('');}
async function admLoadStaff(){
  const res=await admJson('/api/admin/accounts');
  if(!staffToken)return;
  if(!res.ok){admToast(admMsg(res,'Không tải được danh sách tài khoản.'),false);return;}
  staffAccounts=admList(res.data,'accounts');
  document.getElementById('staffBody').innerHTML=staffAccounts.map((a,i)=>{
    const st=a.disabled?['Đã khóa','adm-st-bad']:!ROLE_LABELS[a.role]?['Chưa có vai trò','adm-st-bad']:(a.mustChangePassword?['Chờ đổi mật khẩu tạm','adm-st-wait']:['Đang hoạt động','adm-st-ok']);
    const mine=staffProfile&&a.username===staffProfile.username;
    return `<tr><td>${escHtml(a.fullName)}<div class='cell-sub'>${escHtml(a.username)}</div></td><td>${escHtml(roleLabel(a.role))}</td><td><span class='adm-st ${st[1]}'>${st[0]}</span></td><td class='nw'>${staffDbTime(a.lastLogin)}</td><td class='nw'>${mine?"<span class='cell-sub'>Tài khoản của bạn</span>":`<button class='btn-soft btn-sm' onclick='admOpenStaff(${i})'>Quản lý</button>`}</td></tr>`;
  }).join('');
  await admLoadStaffCourses();
}
async function admLoadStaffCourses(){
  const res=await admJson('/api/courses');
  if(!staffToken)return;
  if(!res.ok){admToast(admMsg(res,'Không tải được danh sách học phần.'),false);return;}
  const lecturers=staffAccounts.filter(a=>a.role==='LECTURER');
  document.getElementById('staffCoursesBody').innerHTML=admList(res.data,'courses').map(c=>{
    const opts=lecturers.map(a=>`<option value='${escHtml(a.username)}' ${a.username===c.lecturerUsername?'selected':''}>${escHtml(a.fullName)} (${escHtml(a.username)})${a.disabled?' - đã khóa':''}</option>`).join('');
    return `<tr><td>${escHtml(c.courseName)}<div class='cell-sub'>${escHtml(c.courseCode)} · ${escHtml(c.room)}</div></td><td>${escHtml(c.lecturerName)}</td><td><select class='ctl' aria-label='Giảng viên học phần ${escHtml(c.courseCode)}' data-code='${escHtml(c.courseCode)}' onchange='admAssignCourse(this)'><option value=''>Chưa phân công</option>${opts}</select></td></tr>`;
  }).join('')||"<tr><td colspan='3' class='adm-empty'>Chưa có học phần nào.</td></tr>";
}
async function admAssignCourse(sel){
  sel.disabled=true;
  const res=await admPost('/api/admin/courses/lecturer',{courseCode:sel.dataset.code,username:sel.value});
  admToast(admMsg(res),admSucceeded(res));
  await admLoadStaffCourses();
}
const STAFF_PW_FIELD="<label class='field'>Mật khẩu của bạn (xác nhận)<input id='staffPw' class='ctl' type='password' autocomplete='current-password'/></label>";
function admOpenNewStaff(){
  admOpenModal('Thêm tài khoản cán bộ',`<div class='panel-sub'>Máy chủ tạo mật khẩu tạm và chỉ hiện một lần. Người nhận phải đặt mật khẩu riêng ở lần đăng nhập đầu tiên.</div>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Họ và tên<input id='staffName' class='ctl' maxlength='100' autocomplete='off'/></label>
  <label class='field'>Tên đăng nhập<input id='staffUser' class='ctl' maxlength='50' autocomplete='off' placeholder='VD: gv.an'/></label>
  <label class='field'>Vai trò<select id='staffRole' class='ctl'>${staffRoleOptions('LECTURER')}</select></label>${STAFF_PW_FIELD}</div>
  <div class='adm-act-row'><button class='btn-primary' onclick="admStaffAction(this,'CREATE')">Tạo tài khoản</button></div><div id='admActionMsg'></div>`);
}
function admOpenStaff(i){
  const a=staffAccounts[i];
  admOpenModal('Tài khoản '+a.username,`<div class='panel-sub'>${escHtml(a.fullName)} · ${escHtml(roleLabel(a.role))}. Khóa, đổi vai trò hoặc đặt lại mật khẩu sẽ đăng xuất người này ngay.</div>
  <input id='staffUser' type='hidden' value='${escHtml(a.username)}'/>
  <div class='adm-grid' style='margin-top:12px;'><label class='field'>Vai trò<select id='staffRole' class='ctl'>${ROLE_LABELS[a.role]?'':"<option value=''>Chưa có vai trò</option>"}${staffRoleOptions(a.role)}</select></label>${STAFF_PW_FIELD}</div>
  <div class='adm-act-row'><button class='btn-primary' onclick="admStaffAction(this,'SET_ROLE')">Đổi vai trò</button><button class='btn-soft' onclick="admStaffAction(this,'RESET_PASSWORD')">Đặt lại mật khẩu</button>${a.disabled?`<button class='btn-soft' onclick="admStaffAction(this,'UNLOCK')">Mở khóa</button>`:`<button class='btn-danger' onclick="admStaffAction(this,'LOCK')">Khóa tài khoản</button>`}</div><div id='admActionMsg'></div>`);
}
async function admStaffAction(btn,action){
  const username=admVal('staffUser'),role=admVal('staffRole');const adminPassword=document.getElementById('staffPw').value;
  if(!adminPassword)return admActionMsg('Hãy nhập mật khẩu của bạn để xác nhận.',false);
  await admBusy(btn,async()=>{
    const res=await admPost('/api/admin/accounts',{action,username,role,fullName:admVal('staffName'),adminPassword});
    if(!admSucceeded(res)){admActionMsg(admMsg(res),false);return;}
    if(res.data.tempPassword)admOpenModal('Mật khẩu tạm',admNote(admMsg(res),'ok')+`<div class='panel-sub' style='margin:12px 0;'>Gửi mật khẩu này cho người dùng. Đóng hộp thoại là không xem lại được.</div><span class='code-pill' style='font-size:20px;user-select:all;'>${escHtml(res.data.tempPassword)}</span>`);
    else{admCloseModal();admToast(admMsg(res),true);}
    await admLoadStaff();
  });
}
let admMustChangePassword=false;
function admOpenChangePassword(forced){
  admMustChangePassword=!!forced;
  admOpenModal('Đổi mật khẩu',(forced?admNote('Bạn đang dùng mật khẩu tạm do quản trị viên cấp. Hãy đặt mật khẩu riêng trước khi dùng console.','bad'):'')+`<div class='adm-grid'><label class='field full'>Mật khẩu hiện tại<input id='admPwOld' class='ctl' type='password' autocomplete='current-password'/></label>
  <label class='field'>Mật khẩu mới (tối thiểu 6 ký tự)<input id='admPwNew' class='ctl' type='password' autocomplete='new-password'/></label>
  <label class='field'>Nhập lại mật khẩu mới<input id='admPwNew2' class='ctl' type='password' autocomplete='new-password'/></label></div>
  <div class='adm-act-row'><button class='btn-primary' onclick='admDoChangePassword(this)'>Đổi mật khẩu</button></div><div id='admPwResult'></div>`);
}
async function admDoChangePassword(btn){
  const out=document.getElementById('admPwResult');
  const oldPw=document.getElementById('admPwOld').value;const pw=document.getElementById('admPwNew').value;const pw2=document.getElementById('admPwNew2').value;
  if(pw.length<6){out.innerHTML=admNote('Mật khẩu mới phải có ít nhất 6 ký tự.','bad');return;}
  if(pw!==pw2){out.innerHTML=admNote('Hai lần nhập mật khẩu mới không khớp.','bad');return;}
  const res=await admBusy(btn,()=>admPost('/api/admin/change-password',{oldPassword:oldPw,newPassword:pw}));
  out.innerHTML=admNote(admMsg(res,'Đổi mật khẩu thành công.'),admSucceeded(res)?'ok':'bad');
  if(admSucceeded(res)&&admMustChangePassword){admMustChangePassword=false;loadInitialStaffData();}
}
