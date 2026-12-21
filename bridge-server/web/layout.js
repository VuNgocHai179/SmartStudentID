let showcaseSid='';let showcaseActiveSid='';
function avatarHue(v){let h=0;for(const ch of String(v||''))h=(h*31+ch.charCodeAt(0))%360;return h;}
function nameInitials(n){const w=String(n||'').trim().split(/\s+/).filter(Boolean);return w.length?(w.length>1?w[w.length-2][0]+w[w.length-1][0]:w[0].slice(0,2)).toUpperCase():'?';}
function bigCardHtml(c,isCur){
  return `<div class='card-btn card-hero${isCur?' active-card':''}'><div class='card-top'><span class='card-org'>Thẻ sinh viên</span>${statusPillHtml(c)}</div><svg class='chip' aria-hidden='true'><use href='#i-chip'/></svg><div class='name'>${escHtml(c.fullName)}</div><div class='sid'>${escHtml(c.studentId)}</div><div class='card-foot'><div class='sub'>Lớp ${escHtml(c.className)}<br>${escHtml(c.department)}</div>${isCur?"<span class='card-now'>Đang trên đầu đọc</span>":''}</div></div>`;
}
function renderCardsShowcase(activeSid){
  showcaseActiveSid=activeSid||'';
  const rail=document.getElementById('cardsListContainer');const stage=document.getElementById('cardsShowcase');if(!rail||!stage)return;
  if(!cachedCards.length){rail.innerHTML='';stage.innerHTML="<div class='showcase-empty'>Chưa có thẻ nào. Hãy phát hành thẻ ở mục Phát hành thẻ.</div>";return;}
  let i=cachedCards.findIndex(c=>c.studentId===showcaseSid);
  if(i<0){i=Math.max(0,cachedCards.findIndex(c=>c.studentId===showcaseActiveSid));showcaseSid=cachedCards[i].studentId;}
  const sl=rail.scrollLeft;
  rail.innerHTML=cachedCards.map((c,k)=>`<button type='button' class='rail-item${k===i?' sel':''}${c.studentId===showcaseActiveSid?' cur':''}' title='${escHtml(c.studentId)} - ${escHtml(c.fullName)}' onclick='showcaseSelect(${k})'><span class='rail-av' style='--h:${avatarHue(c.studentId)}'>${escHtml(nameInitials(c.fullName))}</span><span class='rail-name'>${escHtml(c.fullName)}</span></button>`).join('');
  rail.scrollLeft=sl;
  const c=cachedCards[i];const isCur=c.studentId===showcaseActiveSid;
  const kv=(k,v)=>`<div><dt>${k}</dt><dd>${v}</dd></div>`;
  const main=isCur?"<button class='btn-primary btn-lg' disabled>Đang trên đầu đọc</button>":blankChip?`<button class='btn-primary btn-lg' onclick='writeBlankCardByIndex(${i})'>Ghi lên thẻ trắng</button>`:'';
  stage.innerHTML=`<div class='showcase-info'><div class='eyebrow'>Thẻ sinh viên · ${i+1} / ${cachedCards.length}</div><h2 class='showcase-name'>${escHtml(c.fullName)}</h2><div class='row'><span class='code-pill'>${escHtml(c.studentId)}</span>${statusPillHtml(c)}</div><p class='showcase-lead'>Lớp ${escHtml(c.className)} · ${escHtml(c.department)}</p><dl class='showcase-kv'>${kv('Ngày sinh',escHtml(c.dob))}${kv('Số dư ví',(c.walletBalance??0).toLocaleString('vi-VN')+' đ')}${kv('Điểm rèn luyện',escHtml(c.trainingScore??'-'))}${kv('Buổi điểm danh',escHtml(c.attendanceCount??'-'))}${kv('Serial thẻ',escHtml(c.cardSerial||'-'))}</dl><div class='row'>${main}<button class='btn-soft btn-lg' data-sid='${escHtml(c.studentId)}' onclick='showcaseDetail(this.dataset.sid)'>Xem chi tiết</button></div></div><div class='showcase-visual'>${bigCardHtml(c,isCur)}</div>`;
}
function showcaseSelect(k){
  const c=cachedCards[k];if(!c)return;showcaseSid=c.studentId;renderCardsShowcase(showcaseActiveSid);
  const el=document.querySelector('#cardsListContainer .rail-item.sel');if(el)el.scrollIntoView({block:'nearest',inline:'center',behavior:'smooth'});
}
function showcaseStep(d){if(!cachedCards.length)return;const i=cachedCards.findIndex(c=>c.studentId===showcaseSid);showcaseSelect((i+d+cachedCards.length)%cachedCards.length);}
function showcaseDetail(sid){switchTab('manage');admOpenCard(sid);}
function renderHome(d){
  const set=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v;};
  set('homeStCards',d.totalCards??0);set('homeStAtt',d.totalAttendance??0);set('homeStBooks',d.borrowedBooks??0);set('homeStAudit',d.totalAuditLogs??0);
  const box=document.getElementById('homeReaderCard');if(!box)return;
  const c=cachedCards.find(x=>x.studentId===d.activeStudentId);
  box.innerHTML=c?bigCardHtml(c,true):`<div class='reader-empty'><svg class='ico' aria-hidden='true'><use href='#i-card'/></svg><b>Chưa có thẻ trên đầu đọc</b><span>${d.physicalReader?'Đặt thẻ lên đầu đọc PC/SC hoặc chọn thẻ để ghi.':'Đặt thẻ lên đầu đọc PC/SC. Thẻ ảo được chạm trong Ví thẻ ảo.'}</span><a class='btn-soft' href='/simulator' target='_blank' rel='noopener'>Mở Ví thẻ ảo</a></div>`;
}
