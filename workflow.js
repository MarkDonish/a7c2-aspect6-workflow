'use strict';

// The common rules never expose an installation path. All evidence is owner supplied.
const Aspect6 = (() => {
  const sizes = {
    '3:2': [[7008,4672],[4608,3072],[3504,2336]],
    '4:3': [[6224,4672],[4096,3072],[3120,2336]],
    '16:9': [[7008,3944],[4608,2592],[3504,1968]],
    '1:1': [[4672,4672],[3072,3072],[2336,2336]],
    '17:6': [[7008,2472],[4608,1624],[3504,1240]],
    '65:24': [[7008,2584],[4608,1704],[3504,1296]],
    '5:4': [[5840,4672],[3840,3072],[2928,2336]],
    '7:6': [[5456,4672],[3584,3072],[2720,2336]],
    '21:9': [[7008,3000],[4608,1976],[3504,1504]],
    '2.35:1': [[7008,2984],[4608,1960],[3504,1488]]
  };
  const native = Object.keys(sizes).slice(0,4);
  const ratios = Object.keys(sizes).slice(4);
  const recommended = ['17:6','65:24','7:6','21:9'];
  const bySize = new Map();
  for (const [ratio,pairs] of Object.entries(sizes)) {
    pairs.forEach(([w,h],i)=>bySize.set(w+'×'+h,ratio+' '+'LMS'[i]));
  }
  const identify = (w,h) => bySize.get(Math.max(w,h)+'×'+Math.min(w,h)) || null;
  const features = {
    look: ['创意外观或滤镜','原有槽位、参数、预览和同光线下的成片颜色'],
    menu: ['菜单、语言或界面','菜单名称、顺序、语言和取景显示'],
    video: ['视频或开放画幅','现有视频设置、录制、回放与唤醒后的状态'],
    sound: ['自定义快门音','快门音选择及实际声音'],
    other: ['其他开发','与原作者约定保留的功能和移除后的状态']
  };
  const pairs = {
    none:'未比对文件', reading:'正在读取本地文件', same:'两份文件内容相同',
    different:'两份文件内容不同，请核实来源和日期', error:'比对未完成，请重新选择两份文件'
  };
  function frame(ratio,grade,portrait=false) {
    if(!ratios.includes(ratio) || !['L','M','S'].includes(grade)) throw Error('不支持的画幅或尺寸');
    const n='LMS'.indexOf(grade);
    const [w,h]=sizes['3:2'][n], [width,height]=sizes[ratio][n];
    const x=(w-width)/2,y=(h-height)/2;
    return portrait ? {x:y,y:x,width:height,height:width} : {x,y,width,height};
  }
  function pngName(ratio,grade) {
    frame(ratio,grade);
    return 'A6_'+ratio.replace('.','p').replace(':','-')+'_'+grade+'.PNG';
  }
  function allocate(slots,selection=recommended) {
    const valid=slots.length===4 && slots.every(s=>['held','empty','unknown'].includes(s));
    if (!valid || selection.length>4 || !selection.every(r=>ratios.includes(r))
        || new Set(selection).size!==selection.length) return [];
    const assigned=[];
    slots.forEach((s,index)=>{
      if(s==='empty' && assigned.length<selection.length)
        assigned.push({index,ratio:selection[assigned.length]});
    });
    return assigned;
  }

  function historyNotes(p,mods) {
    if(p.history==='unknown') return ['改动史不明，请先核对原机主或维护者的记录。'];
    if(p.history!=='third') return ['stock','tuned'].includes(p.history) && !mods.length ? [] : ['请重新核对改动史。'];
    if(!mods.length) return ['请逐项登记第三方功能和需要保留的内容。'];
    const notes=[];
    for(const item of mods){
      const title=features[item.type]?.[0] || '其他开发';
      const incomplete=!Object.hasOwn(features,item.type) || !['present','removed'].includes(item.active)
        || !['before','after'].includes(item.order) || item.review!=='checked';
      if(incomplete) notes.push(title+'的版本、现状、顺序或双方说明还未核实。');
      if(item.scope!=='separate') notes.push(title+(item.scope==='shared'
        ? '涉及共用范围，需要同一组合的独立验证。' : '的影响范围未知，请向原维护者确认。'));
      if(item.order==='after') notes.push(title+'在六画幅之后加入，早期整机备份可能覆盖它。');
    }
    return notes;
  }

  function evaluate(p,mods=[],pair='none') {
    const notes=[];
    const modelOK=p.model==='a7c2', healthy=p.health==='ok';
    const firmwareOK=['200','201','later'].includes(p.fw);
    const menuKnown=['native','marker','six'].includes(p.menu);
    if(!healthy) notes.push(p.health==='issue'?'机身有异常或操作尚未结束。停止测试，保留现状。':'先确认相机工作正常。');
    if(!modelOK) notes.push(p.model==='other'?'此工具只为 ILCE-7CM2 设计。':'核对机身型号 ILCE-7CM2。');
    if(!firmwareOK) notes.push(p.fw==='older'?'这个版本不在网格线支持范围。':'核实机身固件版本。');
    if(!menuKnown) notes.push(p.menu==='partial'?'菜单状态异常，先由原维护者核实。':'请查看静止影像的纵横比菜单。');
    notes.push(...historyNotes(p,mods));
    if(p.backup==='foreign') notes.push('请隔离他机备份，不能用于本机恢复。');
    if(!['none','same'].includes(pair)) notes.push(pairs[pair] || '备份情况未知。');
    if(p.license!=='yes') notes.push('生成机内网格线方案需要确认自定义网格线许可。');
    const canPlan=notes.length===0;
    const nativeCheck=modelOK && healthy && menuKnown && firmwareOK;
    const customCheck=nativeCheck && p.fw==='201' && p.menu==='six';
    let title='先补齐机身信息';
    if(p.health==='issue' || p.menu==='partial') title='暂停机身操作';
    else if(p.model==='other' || p.fw==='older') title='仅使用电脑端工具';
    else if(customCheck) title='已有六档，核对原片';
    else if(canPlan) title='可规划取景网格线';
    else if(healthy && modelOK && firmwareOK && menuKnown) {
      title=notes.length===1 && p.license!=='yes' ? '可用内置标记或电脑预览' : '先核实保留项';
    }
    return {title,notes,canPlan,nativeCheck,customCheck,installable:false};
  }

  function judge(expected,actual,origin,ownCopy,decision) {
    if(ownCopy) return 'copy';
    if(origin!=='original') return 'excluded';
    const [ratio,grade]=expected.split(' ');
    if(!Object.hasOwn(sizes,ratio) || !['L','M','S'].includes(grade)
        || expected!==ratio+' '+grade) return 'context';
    if(!(native.includes(ratio)?decision.nativeCheck:decision.customCheck)) return 'context';
    return expected===actual ? 'match' : 'wrong';
  }
  return {sizes,native,ratios,recommended,features,pairs,identify,frame,pngName,allocate,evaluate,judge};
})();
if(typeof module!=='undefined') module.exports=Aspect6;
