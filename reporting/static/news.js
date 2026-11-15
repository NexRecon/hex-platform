'use strict';
let newsLoaded=false, newsItems=[], newsTranslationTimer=null;
const newsStatusNames={pending:'بانتظار المراجعة',accepted:'معتمدة للمراجعة الداخلية',rejected:'مستبعدة'};
function damascusDate(value){
  if(!value)return 'تاريخ النشر غير متوفر';
  const date=new Date(value);if(Number.isNaN(date.getTime()))return 'تعذر قراءة التاريخ: '+value;
  return new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Damascus',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).format(date)+' (Asia/Damascus)';
}
async function newsLoad(){
  const data=await api('news?status='+encodeURIComponent($('#news-status').value));
  newsLoaded=true;
  newsItems=data.items||[];
  const sync=data.sync||{};
  $('#news-feed-status').textContent=' المصدر: '+(data.feeds||[]).join('، ')+
    (sync.checked_at?' • آخر جلب: '+sync.checked_at:' • لم يجرِ أول جلب بعد')+
    (sync.errors?.length?' • تعذر الاتصال بالمصدر':'');
  $('#news-count').textContent='عدد الأخبار: '+data.count;
  if(newsTranslationTimer){clearTimeout(newsTranslationTimer);newsTranslationTimer=null;}
  if(data.translation_pending){
    $('#news-feed-status').textContent+=' • الترجمة المحلية قيد التجهيز: '+data.translation_pending+' خبر';
    newsTranslationTimer=setTimeout(()=>run(newsLoad),10000);
  }
  const list=$('#news-list'); list.replaceChildren();
  if(!newsItems.length){list.append(el('p','لا توجد أخبار بهذه الحالة.','empty'));return;}
  for(const item of newsItems){
    const card=el('article',undefined,'panel news-card');
    const heading=el('h3',item.title_ar||item.title||'خبر بلا عنوان');
    const meta=el('p',(item.source||'مصدر غير معروف')+' • '+(item.published_at||'تاريخ النشر غير متوفر')+' • '+newsStatusNames[item.status]);
    meta.className='muted';
    const translated=el('p',item.content_ar||'الترجمة المحلية قيد التجهيز؛ النص الإنكليزي ورابط المصدر متاحان للمراجعة.');
    translated.className='news-content';
    const link=el('a','فتح الخبر في موقع المصدر ↗');link.href=item.link;link.target='_blank';link.rel='noopener noreferrer';link.dir='ltr';
    card.append(heading,meta,el('p','نوع الخبر: '+(item.news_type||'غير محدد')),
      el('p','الخطورة حسب المصدر: '+(item.severity||'غير مذكورة بالمصدر')),
      el('p','أولوية المتابعة: '+(item.priority||'غير محددة')),
      el('p','وقت النشر كما ورد: '+(item.published_source||'غير متوفر')),
      el('p','وقت النشر بتوقيت دمشق: '+damascusDate(item.published_at)),
      el('p',item.translation_status==='translated'?'ترجمة آلية محلية داخل Docker':'حالة الترجمة: '+(item.translation_status||'بانتظار المعالجة')),
      translated);
    if(item.content_truncated)card.append(el('p','تنبيه: موجز المصدر أطول من الحد المخزن؛ افتح رابط المصدر للنص الكامل.','muted'));
    const original=el('details',undefined,'news-original');
    original.append(el('summary','النص الإنكليزي الأصلي للمقارنة'),el('p',item.content_en||item.summary||'لا يوجد نص مرفق من الموجز.'));
    card.append(original);
    if(item.cves?.length)card.append(el('p','معرّفات CVE: '+item.cves.join('، ')));
    card.append(link);
    if(item.review_note)card.append(el('p','ملاحظة المراجع: '+item.review_note,'muted'));
    if(item.status==='pending'){
      const controls=el('div',undefined,'actions');
      const accept=el('button','اعتماد للمراجعة الداخلية','primary');
      const reject=el('button','استبعاد');
      accept.onclick=()=>run(()=>reviewNews(item,'accepted'));
      reject.onclick=()=>run(()=>reviewNews(item,'rejected'));
      controls.append(accept,reject);card.append(controls);
    }
    list.append(card);
  }
}
async function reviewNews(item,status){
  const result=await api('news/'+encodeURIComponent(item._id)+'/review',{status});
  if(!result.ok)throw Error('لم يُحفظ قرار المراجعة');
  await newsLoad();
  message(status==='accepted'?'حُفظ الخبر كمعتمد للمراجعة الداخلية. لم يُنشر كتقرير OpenCTI تلقائياً.':'استُبعد الخبر من القائمة المعلقة.');
}
async function refreshNews(){
  const button=$('#news-refresh');button.disabled=true;
  try{
    const data=await api('news/refresh',{});
    await newsLoad();newsLoaded=true;
    const errors=(data.errors||[]).length?' تعذر تحديث: '+data.errors.join('، '):'';
    message('اكتمل جلب الموجز. أخبار جديدة: '+data.added+'؛ موجودة مسبقاً: '+data.updated+'.'+errors);
  }finally{button.disabled=false;}
}
$('#news-refresh').onclick=()=>run(refreshNews);
$('#news-load').onclick=()=>run(newsLoad);
$('#news-status').onchange=()=>run(newsLoad);
$('#news-export').onclick=()=>downloadReport('/api/news/report.pdf?status='+encodeURIComponent($('#news-status').value),
  'cyber-news-'+$('#news-status').value+'.pdf','تم تجهيز تقرير الأخبار. الخطورة غير المستنتجة تظهر كما ذكرها المصدر فقط.');
window.addEventListener('news-tab-open',()=>{if(!newsLoaded)run(newsLoad);});
