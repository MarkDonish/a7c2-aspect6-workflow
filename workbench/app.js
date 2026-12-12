'use strict';

(() => {
  const A=Aspect6, M=LocalMedia;
  const $=id=>document.getElementById(id);
  const all=selector=>Array.from(document.querySelectorAll(selector));
  const msg=(id,text)=>{$(id).textContent=text;};
  const selected=id=>$(id).selectedOptions[0].textContent;
  const grades=['L','M','S'];
  const gradeIndex=g=>grades.indexOf(g);
  const dimensions=(ratio,grade)=>A.sizes[ratio][gradeIndex(grade)].join('×');
  const statuses={match:'尺寸相符',wrong:'错档或不符',copy:'本工具副本',invalid:'读取失败',
    context:'机身条件不符',excluded:'来源不符',reading:'读取中'};
  const current=()=>({model:$('model').value,fw:$('fw').value,health:$('health').value,
    history:$('historyType').value,menu:$('menu').value,license:$('license').value,backup:$('backup').value});
  const choiceText=id=>$(id).parentElement.firstChild.textContent+'　'+selected(id);
  const photoHelp=$('photoNote').textContent;
  let grade='L',ratio='2.35:1',image=null,working=false;
  let pair='none',selectedFiles=[null,null],pairRound=0,gridRound=0;
  let priorities=A.recommended.slice(),assignment=[],decision;
  let attempts=new Map(),pending='',checkRound=0,checking=false;
  const observations=new Map();
  const $el=(tag,text,cls)=>{
    const n=document.createElement(tag);
    if(text) n.textContent=text;
    if(cls) n.className=cls;
    return n;
  };

  function download(blob,name){
    const link=$el('a');
    link.href=URL.createObjectURL(blob);
    link.download=name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(()=>URL.revokeObjectURL(link.href),30000);
  }
  function dropdown(id,label,values){
    const line=$el('label',label),select=$el('select');
    select.id=id;
    for(const [key,value] of Object.entries(values)) select.add(new Option(value,key));
    line.append(select);
    return line;
  }
  function toggle(id,text,value){
    const label=$el('label','','check'),box=$el('input');
    box.type='checkbox';box.id=id;box.value=value;
    label.append(box,document.createTextNode(text));
    return label;
  }
  function page(id){
    all('.panel').forEach(panel=>{panel.hidden=panel.id!==id;});
    all('[data-panel]').forEach(b=>{
      if(b.dataset.panel===id) b.setAttribute('aria-current','step');
      else b.removeAttribute('aria-current');
    });
    window.scrollTo(0,0);
    const first=$(id).querySelector('h2');
    first.tabIndex=-1;
    first.focus({preventScroll:true});
  }
  all('[data-panel],[data-go]').forEach(b=>b.onclick=()=>page(b.dataset.panel||b.dataset.go));

  function renderFrame(){
    const vertical=!!image && image.height>image.width;
    const rect=A.frame(ratio,grade,vertical);
    const {x,y,width,height}=rect;
    const side=100*x/(width+2*x), top=100*y/(height+2*y);
    $('mask').style.inset=top+'% '+side+'%';
    $('field').classList.toggle('vertical',vertical);
    $('photo').hidden=!image;
    $('landscape').toggleAttribute('hidden',!!image);
    msg('viewSource',image?'原图 · '+grade:'示意图 · 3:2');
    msg('currentRatio',ratio);
    msg('dimensions',width+' × '+height+' px');
    msg('offset',(x?'左右各裁 ':'上下各裁 ')+(x||y)+' px');
    all('#ratios button').forEach(b=>{
      b.setAttribute('aria-pressed',String(b.dataset.ratio===ratio));
      b.disabled=working;
    });
    all('#grades button').forEach(b=>{
      b.setAttribute('aria-pressed',String(b.textContent===grade));
      b.disabled=!!image||working;
    });
    $('one').disabled=$('all').disabled=!image||working;
    $('pick').disabled=$('removePhoto').disabled=working;
    $('reset').disabled=working;
    $('removePhoto').hidden=!image;
  }
  function buildChooser(){
    for(const r of A.ratios){
      const b=$el('button'),shape=$el('i'),inside=$el('b');
      const [w,h]=A.sizes[r][0];
      inside.style.width=100*w/7008+'%';
      inside.style.height=100*h/4672+'%';
      shape.append(inside);b.append(shape,document.createTextNode(r));
      b.dataset.ratio=r;
      b.onclick=()=>{ratio=r;renderFrame();};
      $('ratios').append(b);
    }
    all('#grades button').forEach(b=>b.onclick=()=>{grade=b.textContent;renderFrame();});
    renderFrame();
  }
  async function decode(file){
    const info=await M.inspect(file);
    const bitmap=await createImageBitmap(file,{imageOrientation:'from-image'});
    const {width:w,height:h}=bitmap;
    if(!((w===info.width && h===info.height)||(w===info.height && h===info.width))){
      bitmap.close();
      throw Error('无法确认方向');
    }
    return {bitmap,key:A.identify(w,h),copy:info.ownCopy};
  }
  function clearImage(){
    if(image) image.close();
    image=null;
    $('photo').width=$('photo').height=1;
    $('openPhoto').value='';
    msg('photoNote',photoHelp);
    renderFrame();
  }
  $('pick').onclick=()=>$('openPhoto').click();
  $('removePhoto').onclick=clearImage;
  $('openPhoto').onchange=async event=>{
    const file=event.target.files[0];
    if(!file || working) return;
    working=true;clearImage();msg('photoNote','正在本机解码，原图不会上传。');
    try{
      const {bitmap,key}=await decode(file);
      if(!key?.startsWith('3:2 ')){bitmap.close();throw Error('非 3:2');}
      image=bitmap;grade=key.slice(-1);
      const canvas=$('photo');
      canvas.width=image.width>image.height?1200:800;
      canvas.height=image.width>image.height?800:1200;
      canvas.getContext('2d').drawImage(image,0,0,canvas.width,canvas.height);
      msg('photoNote','已按原图锁定 '+grade+' 档。导出副本会重新编码，不复制原图 EXIF，色彩可能改变。');
    }catch{
      clearImage();
      msg('photoNote','无法读取。请选择完整的 3:2 JPEG，长边为 7008、4608 或 3504，单张最多 64 MiB。');
    }finally{working=false;renderFrame();}
  };
  async function crop(r){
    const rect=A.frame(r,grade,image.height>image.width);
    const {width,height,x,y}=rect;
    const canvas=$el('canvas');
    canvas.width=width;canvas.height=height;
    try{
      canvas.getContext('2d',{alpha:false}).drawImage(image,x,y,width,height,0,0,width,height);
      const jpeg=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',0.96));
      const copy=M.tagCopy(jpeg);
      const actual=await M.inspect(copy);
      if(!actual.ownCopy || actual.width!==width || actual.height!==height) throw Error('输出尺寸不符');
      return {copy,name:A.pngName(r,grade).replace('.PNG','.JPG')};
    }finally{canvas.width=canvas.height=1;}
  }
  async function exportCrops(multiple){
    if(working || !image) return;
    working=true;renderFrame();
    try{
      const list=multiple?A.ratios:[ratio], files=[];
      for(const r of list){
        msg('photoNote','正在电脑上裁切 '+r+'，仅导出新副本…');
        const {copy,name}=await crop(r);
        if(!multiple) download(copy,name);
        else files.push({name,data:new Uint8Array(await copy.arrayBuffer())});
      }
      if(multiple) download(M.archive(files),'Aspect6_Copies_'+grade+'.zip');
      msg('photoNote','已请求保存 '+list.length+' 张重新编码的机外副本。请勿将其作为机内直出样片。');
    }catch{msg('photoNote','未能导出，请用桌面浏览器单张导出。原图没有改变。');}
    finally{working=false;renderFrame();}
  }
  $('one').onclick=()=>exportCrops(false);
  $('all').onclick=()=>exportCrops(true);

  const modChoices={
    active:['当前状态',{unknown:'不确定',present:'仍在使用',removed:'已移除且有记录'}],
    order:['加入时间',{unknown:'不确定',before:'早于六档或尚无六档',after:'在六档之后'}],
    scope:['与本次功能的影响范围',{unknown:'不确定',shared:'存在共用范围',separate:'已核实互相独立'}],
    review:['版本与双方说明',{unknown:'尚未核实',checked:'已逐项对照'}]
  };
  function buildModifications(){
    for(const [id,[name,retain]] of Object.entries(A.features)){
      const item=$el('div'),choices=$el('div','','form');
      choices.hidden=true;
      const label=toggle('mod-'+id,name,id);
      const note=$el('p','复核项目　'+retain,'hint wide');
      for(const [field,[title,options]] of Object.entries(modChoices)){
        choices.append(dropdown(id+'-'+field,title,options));
      }
      choices.append(note);
      item.append(label,choices);$('featureList').append(item);
      label.firstChild.onchange=e=>{
        choices.hidden=!e.target.checked;
        if(choices.hidden) choices.querySelectorAll('select').forEach(s=>s.selectedIndex=0);
      };
    }
    $('featureList').onchange=e=>{
      $('retainedRecord').checked=false;
      const id=e.target.id.split('-').filter(s=>Object.hasOwn(A.features,s))[0];
      const label=A.features[id]?.[0];
      for(const [key,value] of observations){
        if(label && key.startsWith(label+'符合') && value==='yes') observations.delete(key);
      }
      renderChecks();
      refresh();
    };
  }
  function modifications(){
    if(current().history!=='third') return [];
    return all('#featureList input:checked').map(node=>{
      const info={type:node.value};
      for(const field of Object.keys(modChoices)) info[field]=$(node.value+'-'+field).value;
      return info;
    });
  }

  function pairUpdate(){
    const round=++pairRound;
    ['A','B'].forEach((letter,i)=>msg('pick'+letter,(selectedFiles[i]?'已选择 ':'选择副本 ')+letter));
    if(!selectedFiles.every(Boolean)){
      pair=selectedFiles.some(Boolean)?'error':'none';
      refresh();
      if(pair==='error') msg('pairStatus','再选择另一个副本，或清除两份选择。');
      return;
    }
    pair='reading';refresh();
    M.compare(...selectedFiles).then(verdict=>{
      if(round!==pairRound) return;
      pair=verdict;selectedFiles=[null,null];
      ['A','B'].forEach(letter=>msg('pick'+letter,'重新选择 '+letter));
      refresh();
    });
  }
  function clearPair(){
    ++pairRound;pair='none';selectedFiles=[null,null];
    ['A','B'].forEach(letter=>{
      $('file'+letter).value='';msg('pick'+letter,'选择副本 '+letter);
    });
  }
  ['A','B'].forEach((letter,index)=>{
    $('pick'+letter).onclick=()=>$('file'+letter).click();
    $('file'+letter).onchange=e=>{
      if(!e.target.files[0]) return;
      selectedFiles[index]=e.target.files[0];e.target.value='';
      pairUpdate();
    };
  });
  $('clearPair').onclick=()=>{clearPair();refresh();};
  function resetFileChecks(){
    all('#fileChecklist input').forEach(box=>{box.checked=false;});
  }
  $('backup').onchange=()=>{clearPair();resetFileChecks();refresh();};

  const slots=()=>all('#slots select').map(el=>el.value);
  function buildPlanner(){
    for(let i=0;i<4;i++){
      $('slots').append(dropdown('slot'+i,'自定义 '+(i+1),{unknown:'未确认 · 保留',held:'已占用 · 保留',empty:'已确认空闲'}));
    }
    for(const [i,r] of A.ratios.entries()){
      const label=toggle('want'+i,r,r);
      label.firstChild.onchange=e=>{
        priorities=priorities.filter(x=>x!==r);
        if(e.target.checked && priorities.length<4) priorities.push(r);
        refresh();
      };
      $('preferences').append(label);
    }
    $('defaults').onclick=()=>{priorities=A.recommended.slice();refresh();};
    $('slots').onchange=refresh;
    $('license').onchange=()=>{all('#slots select').forEach(el=>el.selectedIndex=0);refresh();};
    $('gridGrade').onchange=refresh;
  }
  function showPlan(){
    ++gridRound;
    assignment=decision.canPlan?A.allocate(slots(),priorities):[];
    const table=$('planTable');
    table.replaceChildren();
    all('#preferences input').forEach(input=>{
      input.checked=priorities.includes(input.value);
      input.disabled=!input.checked && priorities.length===4;
    });
    slots().forEach((status,i)=>{
      const row=$el('div','','entry'),pick=assignment.find(x=>x.index===i);
      row.append($el('span','自定义 '+(i+1)));
      if(pick) row.append($el('b',pick.ratio),$el('code',A.pngName(pick.ratio,$('gridGrade').value)));
      else row.append($el('span',({held:'已占用，保留',unknown:'未确认，保留',empty:'空闲，暂不分配'})[status]));
      table.append(row);
    });
    const rest=priorities.filter(r=>!assignment.some(x=>x.ratio===r));
    const ordered=priorities.length?'优先顺序为 '+priorities.join(' → ')+'。':'请先选择要分配的比例。';
    msg('planNote',!decision.canPlan?decision.notes.join(' '):ordered+
      (rest.length?'以下比例缺少空位，暂不打包　'+rest.join('、'):'只导出上面已分配的 PNG。'));
    $('planNote').dataset.tone=assignment.length?'ok':'warn';
    $('exportLines').disabled=!assignment.length;
    msg('exportLines',assignment.length?'保存 '+assignment.length+' 份构图线 ZIP':'暂无可导出的构图线');
    msg('gridResult','630 × 420 RGBA PNG · 取景辅助，不会改变照片尺寸。');
  }
  $('exportLines').onclick=async()=>{
    if(!decision.canPlan || !assignment.length) return;
    const round=++gridRound, size=$('gridGrade').value;
    $('exportLines').disabled=true;
    try{
      const blob=await M.gridPack(A,assignment.map(x=>x.ratio),size);
      if(round!==gridRound) return;
      download(blob,'Aspect6_Grid_'+size+'.zip');
      msg('gridResult','已请求下载。请按清单逐个核实空位，保留卡上已有文件。');
    }catch{
      if(round===gridRound) msg('gridResult','打包失败。请用支持 CompressionStream 的本地浏览器。');
    }finally{if(round===gridRound) $('exportLines').disabled=false;}
  };

  const generalChecks=['拍摄菜单与实际取景边界一致','写卡、自动检视、回放及放大正常','镜头识别、对焦和曝光正常',
    '日常休眠唤醒、开关机后状态正常'];
  const choices={unknown:'未核实',yes:'已核实',no:'异常'};
  function checks(){
    const list=generalChecks.slice();
    if($('phase').value==='existing') list.push('六个选项各自可选，21:9 与 2.35:1 无对调');
    if($('phase').value==='removed') list.push('六个选项已消失，原厂四档均保留');
    if(current().history==='tuned') list.push('原有机内调色参数和效果保留');
    for(const mod of modifications()){
      const target=A.features[mod.type];
      list.push(target[0]+'符合原状态，已核对'+target[1]);
    }
    return list;
  }
  function resetChecks(){
    ++checkRound;checking=false;pending='';attempts.clear();
    $('original').value='';
    observations.clear();
    renderChecks();
    msg('proofNote','先选当时的菜单画幅和尺寸，再读一张原片。不要用本页生成的副本。');
    $('proofNote').dataset.tone='';
  }
  function renderChecks(){
    const list=checks();
    // Retain an outstanding anomaly even if the corresponding feature is unchecked.
    for(const [key,value] of observations) if(value==='no' && !list.includes(key)) list.push(key);
    $('functional').replaceChildren(...list.map((text,i)=>{
      const label=dropdown('test'+i,text,choices);
      const select=label.lastElementChild;
      select.value=observations.get(text)||'unknown';
      select.onchange=()=>observations.set(text,select.value);
      return label;
    }));
  }
  function readiness(){
    const mode=$('phase').value;
    if(!decision.nativeCheck) return '机身资料不足或不在范围内，只能对照尺寸表。';
    if(mode==='existing' && !decision.customCheck) return '新增六档仅核对 2.01 的完整六档菜单。可切换到「原厂四档对照」。';
    if(mode==='removed' && current().menu==='six') return '机身仍显示六档，请确认移除状态。可核对原厂四档。';
    if($('origin').value!=='original') return '请核实来源。仅按构图框估算、回放另存或机外导出均不能计为直出。';
    return '';
  }
  function totals(){
    let native=0,custom=0,problems=0;
    for(const [key,result] of attempts){
      if(result.state!=='match') problems++;
      else if(A.native.includes(key.split(' ')[0])) native++;
      else custom++;
    }
    return {native,custom,problems};
  }
  function showConclusion(){
    const mode=$('phase').value;
    const {native,custom,problems}=totals();
    const flags=all('#functional select').map(x=>x.value);
    const unknown=flags.filter(x=>x==='unknown').length;
    msg('counts','原厂 '+native+'/12'+(mode==='existing'?' · 新增 '+custom+'/18':''));
    let message=readiness() || '请按行检查所有原图，再核对右侧的机身功能。';
    if(flags.includes('no')) message='已记录异常。停止新的机身测试，保留现场并联系维护者。';
    else if(problems) message='有 '+problems+' 项不符或来源有疑问。请核对原片和当时的菜单。';
    else if(!readiness() && native===12 && (mode!=='existing'||custom===18))
      message=unknown?'尺寸均相符，另有 '+unknown+' 项功能未核实。':'尺寸相符，功能为机主自报。未独立验证安装、恢复或他机兼容。';
    msg('conclusion',message);
    $('conclusion').dataset.tone=flags.includes('no')||problems?'warn':'';
    $('report').disabled=$('reportEnd').disabled=checking || pair==='reading';
  }
  function showProof(){
    const mode=$('phase').value;
    const matrix=$('matrix');
    matrix.replaceChildren();
    const reason=readiness();
    msg('phaseHint',reason || (mode==='removed'
      ?'复核已经移除六档的机身。只核对既有结果，请勿为此执行恢复。'
      :'只在工作正常时核对。出现异常时请停止，保留已知记录。'));
    for(const t of ['比例',...grades]) matrix.append($el('strong',t));
    const rows=mode==='existing'?A.native.concat(A.ratios):A.native;
    for(const r of rows){
      matrix.append($el('strong',r));
      for(const g of grades){
        const key=r+' '+g,record=attempts.get(key);
        const btn=$el('button',dimensions(r,g),'outline');
        const state=checking&&key===pending?'reading':record?.state;
        const text=state?statuses[state]:(reason?'仅对照':'选原片');
        btn.append($el('small',text));
        btn.dataset.key=key;btn.dataset.match=state||'';
        btn.setAttribute('aria-label',key+' '+dimensions(r,g)+' '+text);
        btn.disabled=checking || !!reason;
        btn.onclick=()=>{pending=key;$('original').click();};
        matrix.append(btn);
      }
    }
    showConclusion();
  }
  $('original').onchange=async e=>{
    const f=e.target.files[0];
    if(!f || checking || !pending || readiness()) return;
    const id=++checkRound,key=pending;
    e.target.value='';checking=true;
    showProof();msg('proofNote','正在解码 '+key+'…');
    let result={state:'invalid'};
    try{
      const photo=await decode(f);
      const {width,height}=photo.bitmap;photo.bitmap.close();
      const state=A.judge(key,photo.key,$('origin').value,photo.copy,decision);
      result={state,dims:Math.max(width,height)+'×'+Math.min(width,height),actual:photo.key};
    }catch{result={state:'invalid'};}
    if(id!==checkRound) return;
    attempts.set(key,result);checking=false;
    msg('proofNote',key+' · '+statuses[result.state]+(result.dims?'。读到 '+result.dims:'，请换用完整 JPEG。')
      +(result.actual && result.actual!==key?'，对应 '+result.actual+'。请检查是否选错档位。':''));
    $('proofNote').dataset.tone=result.state==='match'?'ok':'warn';
    showProof();
    all('#matrix button').find(btn=>btn.dataset.key===key)?.focus({preventScroll:true});
  };
  $('phase').onchange=$('origin').onchange=$('clearProof').onclick=()=>{resetChecks();refresh();};
  $('functional').onchange=()=>refresh();

  const backupText={
    unknown:'来源和覆盖范围未确认。照片、设置及第三方功能需要分别留存。',
    none:'先独立保存照片和可导出的设置。请勿使用别人的机身备份。',
    settings:'菜单设置只覆盖部分选项，不包含完整机身状态或第三方功能。',
    early:'早期检查点仅代表采集时的部分状态，不能自动恢复之后添加的功能。',
    current:'另行核对机身归属、时间、范围、保留项和恢复记录。文件相同无法代替恢复验证。',
    foreign:'他机文件请单独保管，不能用于本机恢复。'
  };
  function refresh(){
    const p=current(),mods=modifications();
    decision=A.evaluate(p,mods,pair);
    const issue=all('#functional select').some(s=>s.value==='no');
    if(issue){
      decision.title='暂停机身操作';
      decision.notes.unshift('功能复核有异常，停止新的机身测试。');
      decision.canPlan=decision.nativeCheck=decision.customCheck=false;
    }
    msg('summary',decision.title);
    $('notice').hidden=!(issue||p.health==='issue'||p.menu==='partial');
    msg('notice','暂停机身操作。读写或官方更新中不要断电、拔线或取卡。记录提示和指示灯，勿重复开关机或试刷。请联系原维护者或索尼服务。');
    msg('advice',decision.title);
    msg('nextHint',decision.customCheck
      ?'在第四步核对已有原片，不需要网格线许可。请勿重复安装。'
      :decision.notes[0] || '先记录保留项，再在第三步选择空闲位置。');
    $('modifications').hidden=p.history!=='third';
    msg('historySummary',({unknown:'未确认改动史，需向原机主核实。',stock:'已选择没有其他改动。对照原厂四个纵横比。',
      tuned:'仅机内调参。请记录现有外观参数，保留同场景参考照片。',third:'有第三方改动历史。即使后来移除也需登记。'})[p.history]);
    msg('backupHint',backupText[p.backup]);
    msg('pairStatus',A.pairs[pair]);
    $('pairStatus').dataset.tone=pair==='same'?'ok':['different','error'].includes(pair)?'warn':'';
    $('issues').replaceChildren(...decision.notes.map(note=>$el('li',note)),
      $el('li','没有经验证的通用安装与移除方案。不要覆盖现有改动或套用他机资料。'));
    showPlan();showProof();
  }
  function clearDownstream(){
    all('#featureList input').forEach(b=>{b.checked=false;b.parentElement.nextElementSibling.hidden=true;});
    all('#featureList select,#slots select,#backup,#license,#origin,#gridGrade').forEach(s=>s.selectedIndex=0);
    priorities=A.recommended.slice();
    $('phase').value=current().menu==='six' && current().fw==='201'?'existing':'baseline';
    clearPair();resetFileChecks();resetChecks();refresh();
  }
  $('identity').onchange=clearDownstream;
  $('reset').onclick=()=>{if(!working) $('confirmReset').showModal();};
  $('cancel').onclick=()=>$('confirmReset').close();
  $('confirm').onclick=()=>{
    $('confirmReset').close();
    all('#identity select').forEach(s=>s.selectedIndex=0);
    grade='L';ratio='2.35:1';
    clearImage();clearDownstream();page('body');
  };

  function report(){
    if(checking || pair==='reading') return;
    const out=['Aspect6 0.2 · 机主离线核对单','自报记录，不能证明通用兼容或恢复能力。本版不提供机内安装。','',
      '一　机身资料',...['model','fw','health','menu','historyType'].map(choiceText),decision.title,'',
      '二　保留项与备份'];
    for(const mod of modifications()){
      const [title,keep]=A.features[mod.type];
      out.push(title+' · '+Object.keys(modChoices).map(k=>selected(mod.type+'-'+k)).join(' / '),'复核　'+keep);
    }
    out.push(choiceText('backup'),backupText[current().backup],
      ...all('#fileChecklist input').map(box=>(box.checked?'[自报完成] ':'[未确认] ')+box.parentElement.textContent),
      '文件取回不代表机身可恢复。异常时停止测试，读写或官方更新中不要断电、拔线或取卡。',A.pairs[pair],
      '摘要相同不证明恢复能力或两份副本的独立性。',...decision.notes,'','三　构图辅助',choiceText('license'));
    slots().forEach((s,i)=>{
      const sel=assignment.find(x=>x.index===i);
      out.push('自定义 '+(i+1)+'　'+selected('slot'+i)+(sel?' → '+sel.ratio+' / '+A.pngName(sel.ratio,$('gridGrade').value):''));
    });
    out.push('只记录分配意向，不代表实际导入。','3:2 拍摄时，使用 PNG 前关闭纵横标记，使用内置标记前关闭网格线。',
      '5:4 和 2.35:1 有机内标记可选。参考线不能改变照片尺寸。','','四　原片与功能',
      choiceText('phase'),choiceText('origin'),$('counts').textContent);
    for(const [key,result] of attempts){
      out.push(key+'　'+statuses[result.state]+'　'+(result.dims||'未读取')+'　'+(result.actual||''));
    }
    all('#functional select').forEach(s=>out.push(choiceText(s.id)));
    out.push($('conclusion').textContent,'','请勿公开备份、原图、序列号或完整操作日志。');
    download(new Blob(['\ufeff',out.join('\n'),'\n'],{type:'text/plain;charset=utf-8'}),'Aspect6_Report.txt');
  }
  $('report').onclick=$('reportEnd').onclick=report;
  buildChooser();buildModifications();buildPlanner();
  all('#identity select').forEach(s=>s.selectedIndex=0);
  clearDownstream();
})();
