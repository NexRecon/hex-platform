'use strict';

const vulnSeverity = {CRITICAL:'حرجة', HIGH:'مرتفعة', MEDIUM:'متوسطة', LOW:'منخفضة'};
const vulnBasisLabel = {published:'تاريخ نشر الثغرة في NVD', modified:'آخر تعديل في NVD', imported:'تاريخ دخولها إلى OpenCTI'};
const VULN_LIMIT = 500;
let vulnLastCount = null;
// Several requests can overlap while a user edits the form. Keep only the
// response belonging to the latest filter values; an old response must never
// overwrite a newer one, and an old failure must never replace a newer result.
let vulnRequestSeq = 0;

function vulnQuery(){
  const q = new URLSearchParams({
    start:$('#vuln-start').value,
    end:$('#vuln-end').value,
    cves:$('#vuln-cves').value.trim(),
    basis:$('#vuln-basis').value,
    severity:$('#vuln-severity').value,
    scope:$('#vuln-scope').value
  });
  if($('#vuln-kev').checked) q.set('kev','1');
  return q.toString();
}

// Returns an Arabic problem description, or '' when the form can be sent.
function vulnProblem(){
  const start=$('#vuln-start').value, end=$('#vuln-end').value;
  if($('#vuln-cves').value.trim()) return '';          // explicit ids ignore the dates
  if(!start||!end) return 'اختر تاريخ البداية والنهاية.';
  if(end<start) return 'يجب أن يكون تاريخ البداية قبل تاريخ النهاية.';
  return '';
}

function safeVulnLink(parent,url,label){
  try{
    const u=new URL(url);
    if(!['http:','https:'].includes(u.protocol)||u.username||u.password)return;
    const a=el('a',label||url);a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';parent.append(a,el('br'));
  }catch(_){ }
}

function vulnValue(value){return value===null||value===undefined||value===''?'غير متوفر':String(value);}

const vulnHow={relationship:'علاقة مباشرة بالثغرة',indicator:'مؤشر (Indicator) مرتبط بالثغرة',report:'ورد في تقرير مصدر مع الثغرة'};
const vulnKind={ip:'IP',domain:'دومين',url:'رابط'};

function vulnHostsBlock(card,row){
  card.append(el('h4','عناوين IP والدومينات المرتبطة بالثغرة في OpenCTI'));
  const hc=row.host_counts||{},hosts=row.hosts||[];
  if(row.recent_relationships!==null&&row.recent_relationships!==undefined) card.append(el('p','علاقات أُنشئت في الفترة: '+row.recent_relationships+' — المجموع في OpenCTI: '+vulnValue(row.numberOfConnectedElement),'muted'));
  const summaries=row.related_type_summary||[];
  if(summaries.length){
    card.append(el('h4','ماذا تعني الروابط؟'));
    card.append(el('p','هذه الروابط تشرح سياق الثغرة وليست إثباتاً أن أحد أصولنا مصاب. نبدأ بالمنتج، ثم نستخدم البرمجيات والتقنيات لبناء التحقق.','muted'));
    const summaryList=el('ul','vuln-type-summary');
    for(const s of summaries.slice(0,8)){
      const li=el('li');
      li.append(el('strong',s.label+': '+s.count+' — '),el('span',s.meaning+' '),el('span','الإجراء: '+s.action,'muted'));
      summaryList.append(li);
    }
    card.append(summaryList);
  }else{
    const types=Object.entries(row.related_types||{}).sort((a,b)=>b[1]-a[1]).slice(0,8).map(([k,v])=>k+': '+v).join('، ');
    if(types) card.append(el('p','أنواع العناصر المرتبطة: '+types,'muted'));
  }
  for(const g of (row.groups||[])){
    card.append(el('h4',g.title+' ('+g.items.length+')'));
    card.append(el('p',g.what));
    card.append(el('p','للتحقق: '+g.verify,'muted'));
    const list=el('ul');
    const addItem=(parent,e)=>{
      const li=el('li');li.dir='ltr';
      li.append(document.createTextNode((e.mitre_id?e.mitre_id+' — ':'')+e.name+(e.pattern?' — '+e.pattern:'')+' '));
      if(e.mitre_url) safeVulnLink(li,e.mitre_url,'MITRE');
      if(e.url) safeVulnLink(li,e.url,'OpenCTI');
      parent.append(li);
    };
    // The default view is a manager summary. Full relationship lists remain
    // available in OpenCTI through the group's verification link.
    const examples=g.items.filter(e=>e.mitre_url||e.url).slice(0,3);
    for(const e of examples) addItem(list,e);
    if(examples.length) card.append(list);
    if(g.items.length>examples.length) card.append(el('p','و'+(g.items.length-examples.length)+' عناصر إضافية — افتح الرابط أعلاه للتفاصيل الكاملة.','muted'));
  }
  if(!hosts.length){card.append(el('p','لا يوجد IP أو دومين مرتبط بهذه الثغرة في OpenCTI.'+(row.links_note?' '+row.links_note:''),'muted'));return;}
  card.append(el('p',(hc.ip||0)+' IP و'+(hc.domain||0)+' دومين'+(hc.ours?' — منها '+hc.ours+' أصل مسجّل عندنا':'')+(hc.seen?' — '+hc.seen+' ظهرت في أحداث منصتنا':'')));
  card.append(el('p','رابط الموقع أدناه يفتح العنوان للتحقق من الوصول أو الهوية فقط؛ لا يثبت قابلية الاستغلال ولا ينفّذ اختباراً.','muted'));
  const table=document.createElement('table');table.className='vuln-hosts';
  const head=document.createElement('tr');for(const h of ['العنوان / الدومين','رابط الموقع للتحقق','النوع','كيف ارتبط','عندنا']){head.append(el('th',h));}table.append(head);
  for(const h of hosts.slice(0,15)){
    const tr=document.createElement('tr');
    const value=el('td',h.value);value.dir='ltr';
    const verify=el('td');verify.dir='ltr';
    if(h.verification_url) safeVulnLink(verify,h.verification_url,'فتح الموقع للتحقق');
    else verify.append(el('span','لا يوجد رابط مباشر','muted'));
    const mine=h.asset?'أصل مسجّل عندنا':(h.events?'ظهر في '+h.events+' حدث ('+(h.sources||[]).join('، ')+')':'—');
    tr.append(value,verify,el('td',vulnKind[h.kind]||h.kind),el('td',(vulnHow[h.how]||h.how)+((h.via||[]).length?' — '+h.via[0]:'')),el('td',mine,h.asset?'vuln-ours':''));
    table.append(tr);
  }
  card.append(table);
  if(hosts.length>15) card.append(el('p','و'+(hosts.length-15)+' أخرى — القائمة الكاملة (حتى 40) في ملف PDF.','muted'));
}

function vulnCard(row){
  const card=el('article',undefined,'vuln-card');
  const title=el('h3',row.name||'CVE غير مسمى');
  const badge=(text,cls)=>title.append(el('span',text,'vuln-badge '+cls));
  if(row.hosts&&(row.host_counts||{}).ours) badge('أصل لنا بين العناوين ('+row.host_counts.ours+')','here');
  else if(row.open_on_assets) badge('موجودة عندنا ('+row.open_on_assets+')','here');
  else if(row.open_exposures) badge('رُصدت بجانب موقع غير مسجّل ('+row.open_exposures+')','sighted');
  else if((row.exposures||[]).length) badge('حالات مغلقة','closed');
  else if(row.hosts) badge((row.host_counts.ip||0)+' IP / '+(row.host_counts.domain||0)+' دومين','sighted');
  else badge('كتالوج فقط','catalog');
  if(row.x_opencti_cisa_kev===true) badge('مستغلَّة فعلياً (KEV)','kev');
  if(row.in_opencti===false) badge('غير موجودة في OpenCTI','catalog');
  card.append(title);
  const dl=el('dl');
  const sev=vulnSeverity[String(row.x_opencti_cvss_base_severity||'').toUpperCase()]||row.x_opencti_cvss_base_severity||'غير متوفر';
  for(const [label,value] of [
    ['النوع','ثغرة CVE'],
    ['CVSS',row.x_opencti_cvss_base_score===null||row.x_opencti_cvss_base_score===undefined?'غير متوفر':row.x_opencti_cvss_base_score+' — '+sev],
    ['متجه الهجوم',vulnValue(row.x_opencti_cvss_attack_vector)],
    ['CISA KEV',row.x_opencti_cisa_kev===true?'نعم — استغلال معروف':row.x_opencti_cisa_kev===false?'لا — وفق OpenCTI':'غير معروف'],
    ['EPSS',vulnValue(row.x_opencti_epss_score)],
    ['العناصر المرتبطة',vulnValue(row.numberOfConnectedElement)],
    ['تاريخ نشر الثغرة (NVD)',vulnValue(row.created)],
    ['تاريخ دخول OpenCTI',vulnValue(row.created_at)]
  ]) dl.append(el('dt',label),el('dd',value));
  card.append(dl);
  const ours=(row.host_counts||{}).ours||0;
  card.append(el('h4','ضمن أصولنا'));
  card.append(el('p',ours?'نعم — '+ours+' أصل مسجّل':'لا / غير مثبت ضمن أصولنا',ours?'vuln-action urgent':'muted'));
  if((row.summary||[]).length){card.append(el('h4','ما معناها؟'));const ul=el('ul');for(const t of row.summary.slice(0,3))ul.append(el('li',t));card.append(ul);}
  if(row.description){card.append(el('h4','وصف مختصر من المصدر'));card.append(el('p',String(row.description).slice(0,520)));}
  if(row.hosts) vulnHostsBlock(card,row);
  const sightings=row.exposures||[];
  if(sightings.length||!row.hosts) card.append(el('h4','أين توجد عندنا؟'));
  if(!sightings.length&&!row.hosts) card.append(el('p','لا توجد حالة مرتبطة بهذه الثغرة في أحداث المنصة.','muted'));
  for(const e of sightings.slice(0,8)){
    const box=el('div',undefined,'vuln-where'),w=el('dl');
    if(e.asset){
      const asset=el('dd',e.asset);asset.dir='ltr';
      w.append(el('dt','الأصل'),asset,
        el('dt','النوع'),el('dd',vulnValue(e.asset_kind)),
        el('dt','المكان / التصنيف'),el('dd',(e.categories||[]).join(' | ')||'غير مصنّف في السجل'));
      if(e.country) w.append(el('dt','الدولة'),el('dd',e.country));
    }else{
      const hosts=el('dd');hosts.dir='ltr';
      const mentioned=e.mentioned||[];
      if(!mentioned.length) hosts.append(document.createTextNode('لم يُذكر موقع في المعلومة'));
      else {
        hosts.append(document.createTextNode(mentioned.join('، ')));
        for(const target of (e.mentioned_urls||[])) if(target.url) safeVulnLink(hosts,target.url,'فتح الموقع للتحقق');
      }
      w.append(el('dt','الموقع المذكور'),hosts,el('dt','الأصل المسجّل'),el('dd','لا — الموقع غير مسجّل في مركز التقارير بعد'));
    }
    w.append(el('dt','كيف عرفنا'),el('dd',e.source+' — '+(e.title||'')),
      el('dt','تاريخ الرصد'),el('dd',(e.observed_at||e.ingested_at||'غير متوفر').slice(0,19)),
      el('dt','حالة المتابعة'),el('dd',e.review_text));
    box.append(w);
    const src=el('div');safeVulnLink(src,e.source_url,'فتح مصدر المعلومة');if(src.children.length)box.append(src);
    card.append(box);
  }
  if(sightings.length>8) card.append(el('p','و'+(sightings.length-8)+' حالة أخرى — لم تُعرض هنا.','muted'));
  const links=el('div',undefined,'vuln-links');
  safeVulnLink(links,row.opencti_url,'فتح كائن الثغرة في OpenCTI');
  for(const ref of (row.references||[]).slice(0,10)) if(ref.url) safeVulnLink(links,ref.url,'مرجع '+(ref.source_name||'خارجي'));
  if(!links.children.length) links.append(el('span','لا يوجد رابط مرجع متاح.','muted'));
  card.append(links);
  card.append(el('h4','الفائدة / الإجراء'));
  card.append(el('p',row.action||'طابق المنتج والإصدار مع أصولك قبل اعتبار الثغرة قابلة للاستغلال لديك.',row.open_exposures&&row.x_opencti_cisa_kev===true?'vuln-action urgent':'vuln-action'));
  return card;
}

function vulnShowFailure(text){
  // A failed or invalid request must not leave the previous result on screen
  // looking like the answer to the new filters.
  vulnLastCount=null;
  $('#vuln-count').textContent=text;
  $('#vuln-list').replaceChildren();
}

async function vulnLoad(){
  const problem=vulnProblem();
  if(problem){vulnRequestSeq++;vulnShowFailure(problem);return;}
  const requestSeq=++vulnRequestSeq;
  $('#vuln-count').textContent='جارٍ تطبيق فلاتر الثغرات…';
  let d;
  try{
    d=await api('vulnerabilities?'+vulnQuery());
  }catch(e){
    if(requestSeq===vulnRequestSeq) vulnShowFailure('تعذّر تطبيق الفلاتر: '+e.message);
    return;
  }
  if(requestSeq!==vulnRequestSeq)return;
  vulnLastCount=d.count;
  const requested=!!d.requested;
  let text;
  if(d.scope==='catalog') text=d.count+' ثغرة مطابقة من OpenCTI'+(requested?'':' — الفترة حسب: '+(vulnBasisLabel[d.basis]||d.basis))+(d.exposed_total?' — '+d.exposed_total+' منها موجودة عندنا':'');
  else if(d.scope==='connected') text=d.count+' ثغرة من الأنشط في OpenCTI — '+(d.vulnerabilities||[]).reduce((n,v)=>n+((v.host_counts||{}).ip||0)+((v.host_counts||{}).domain||0),0)+' عنوان IP/دومين مرتبط — الفترة = تاريخ إنشاء العلاقات بالثغرات';
  else if(d.scope==='registered') text=d.count+' ثغرة مرتبطة بأصولنا المسجّلة — '+(d.vulnerabilities||[]).filter(v=>v.open_on_assets>0).length+' منها مفتوحة — الفترة = تاريخ رصد المنصة';
  else text=d.count+' ثغرة ذكرتها مصادر المنصة — '+d.exposed_total+' بجانب أصول مسجّلة، '+(d.sighted_total-d.exposed_total)+' بجانب مواقع غير مسجّلة — الفترة = تاريخ رصد المنصة';
  if(d.scope==='registered'&&d.unregistered) text+=' — وهناك '+d.unregistered+' ثغرة ذُكرت دون أصل مسجّل (غير معروضة)';
  if(d.timings) text+=' — الزمن: ترتيب '+d.timings.ranking+'ث، تفاصيل '+d.timings.details+'ث، علاقات '+d.timings.relationships+'ث';
  if(d.capped) text+=' — عُرضت أول '+VULN_LIMIT+' فقط وهناك المزيد؛ ضيّق الفترة أو أضف فلتر الشدة أو KEV'+(d.ordered_by_server?' (الأعلى CVSS أولاً)':' (تعذّر الترتيب حسب CVSS: هذه عينة)');
  if(d.scan_limited) text+=' — الفترة تحوي ثغرات أكثر من حد الفحص؛ النتائج قد تكون ناقصة، قصّر الفترة';
  $('#vuln-count').textContent=text;
  const list=$('#vuln-list');list.replaceChildren();
  if(d.missing&&d.missing.length) list.append(el('p','معرّفات غير موجودة في OpenCTI: '+d.missing.join('، ')+'. لم يستوردها الموصل بعد؛ وجودها في NVD لا يعني وجودها هنا.','empty'));
  if(!d.count){
    if(!(d.missing&&d.missing.length)) list.append(el('p',requested
      ?'لا توجد ثغرات مطابقة للمعرّفات والفلاتر المختارة.'
      :'لا توجد ثغرات مطابقة. جرّب تغيير «الفترة حسب» أو وسّع الفترة أو أزل فلتر الشدة وKEV.','empty'));
    if(d.diagnostics&&(d.diagnostics.connected_error||d.diagnostics.connected_empty)){list.append(el('p',d.diagnostics.connected_error||'لم تُنشأ علاقات بثغرات في OpenCTI خلال هذه الفترة؛ وسّع «من تاريخ» (مثلاً 90 يوماً).','muted'));}
    else if(d.diagnostics){const c=d.diagnostics;list.append(el('p','للتشخيص — أحداث المنصة: '+c.events_total+' | منها تحمل CVE: '+c.events_with_cve+' | منها في هذه الفترة: '+c.events_with_cve_in_period+'. '+(c.events_with_cve?(c.events_with_cve_in_period?'':'وسّع الفترة: الأحداث التي تذكر CVE خارجها'+(c.oldest?' (تواريخها من '+c.oldest+' إلى '+c.newest+').':'.')):'لم تذكر أي من مصادر المنصة معرّف CVE بعد؛ كتالوج OpenCTI يحوي الثغرات العامة لكنه لا يقول أين توجد عندنا (جرّب نطاق «كتالوج OpenCTI»).'),'muted'));}
    return;
  }
  for(const row of d.vulnerabilities) list.append(vulnCard(row));
}

async function vulnExport(){
  const problem=vulnProblem();
  if(problem){message(problem);return;}
  // Use the authenticated endpoint as a normal download. Fetching a Blob and
  // clicking a blob: URL is unreliable in the embedded browser and could make
  // a successful PDF response look like a failed export.
  const a=el('a');
  a.href='/api/vulnerabilities/report.pdf?'+vulnQuery();
  a.download='vulnerabilities-'+$('#vuln-start').value+'-'+$('#vuln-end').value+'.pdf';
  a.rel='noopener';
  a.click();
  message(vulnLastCount===0?'تم تجهيز PDF يثبت عدم وجود ثغرات مطابقة للفلاتر الحالية.':'تم تجهيز تقرير الثغرات PDF بنفس الفلاتر المعروضة، مع الروابط والوصف وحقول CVSS/KEV المتاحة.');
}

async function vulnBreakdown(){
  const box=$('#vuln-breakdown');box.replaceChildren(el('p','جارٍ التحميل…','muted'));
  let d;
  try{d=await api('events/breakdown');}catch(e){box.replaceChildren(el('p','تعذّر تحميل الملخّص: '+e.message,'error'));return;}
  box.replaceChildren();
  box.append(el('p','المجموع '+d.total+' حدث — حقيقي '+d.real+(d.test_data?' (و'+d.test_data+' بيانات اختبار مستثناة)':'')+' — منها تذكر CVE: '+d.with_cve+(d.oldest?' — التواريخ من '+d.oldest+' إلى '+d.newest:'')));
  const sections=[['حسب المصدر','by_source'],['حسب نوع الحدث','by_event_type'],['حسب نوع المعلومة','by_information_type'],['حسب نوع المؤشر (observable)','by_observable'],['أكثر الوسوم','by_tag']];
  for(const [title,key] of sections){
    box.append(el('h4',title));
    const table=document.createElement('table');
    for(const r of d[key]){const tr=document.createElement('tr');const a=document.createElement('td');a.textContent=r.name;a.dir='ltr';const b=document.createElement('td');b.textContent=r.count;tr.append(a,b);table.append(tr);}
    box.append(table);
  }
}

function vulnInitialize(){
  $('#vuln-breakdown-load').onclick=()=>run(vulnBreakdown);
  $('#vuln-end').value=$('#end').value;
  const back=new Date($('#end').value||Date.now());back.setUTCDate(back.getUTCDate()-90);
  $('#vuln-start').value=isNaN(back)?$('#start').value:back.toISOString().slice(0,10);
  $('#vuln-load').onclick=()=>run(vulnLoad);$('#vuln-export').onclick=()=>run(vulnExport);
  // Every filter applies as soon as it is committed, so the list on screen is
  // always the answer to the filters on screen. Enter applies a pasted list.
  const syncBasis=()=>{$('#vuln-basis').disabled=$('#vuln-scope').value!=='catalog';};
  for(const id of ['vuln-start','vuln-end','vuln-basis','vuln-severity','vuln-kev','vuln-scope']) $('#'+id).onchange=()=>{syncBasis();run(vulnLoad);};
  syncBasis();
  $('#vuln-cves').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();run(vulnLoad);}};
  if(new URLSearchParams(location.search).get('tab')==='vulnerabilities') tab('vulnerabilities');
}

window.addEventListener('reporting-ready',vulnInitialize,{once:true});
