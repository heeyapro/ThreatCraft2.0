'use strict';
const $=id=>document.getElementById(id), qs=(s,p=document)=>p.querySelector(s), qsa=(s,p=document)=>[...p.querySelectorAll(s)];
const labels={automotive:'Automotive / Vehicle',ics:'ICS / OT',enterprise:'Enterprise IT'}, systemLabels={automotive:'Vehicle-Level Review',ics:'ICS-Level Review',enterprise:'Enterprise-Level Review'}, libs={asset:'Asset Map',threat:'Threat Map',av:'Attack Vector',dep:'Dependency',impact:'Impact Map'};
const state={domain:'automotive',chosen:'automotive',current:'domain',available:new Set(['domain','setup','dfdBuilder','libraries','example']),returnPage:'setup',job:null,selection:{},hierarchy:{},data:null,tab:'assets',aiTab:'system',library:'asset',zoom:1,page:0,query:'',poll:null,busy:false};
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); const display=x=>Array.isArray(x)?x.join(', '):x==null||x===''?'—':String(x);
const phase=x=>`<span class="phase ${['Entry','In','Through','Out'].includes(x)?x:''}">${esc(x||'—')}</span>`;
function notify(msg,error=false){const n=$('toast');n.textContent=msg;n.className=error?'error':'';n.hidden=false;clearTimeout(notify.t);notify.t=setTimeout(()=>n.hidden=true,5500)}
async function api(path,body){const r=await fetch(path,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const v=await r.json();if(!r.ok||v.error&& !v.status)throw Error(v.error||r.statusText);return v}
function hasCompletedResults(){return ['complete','partial'].includes(state.job?.status)&&!!state.data&&state.available.has('results');}
function renderActions(){const root=$('pageActions');if(root){root.hidden=true;root.replaceChildren();}for(const id of ['changeDomain','resetAnalysis','loadSavedResults'])$(id).disabled=state.busy||state.current==='domain';
 const complete=hasCompletedResults(),toggle=$('switchWorkspace'),inSetup=state.current==='setup';
 toggle.hidden=!complete||!['setup','results','ai','report'].includes(state.current);toggle.disabled=state.busy;toggle.textContent=inSetup?'Analysis Results':'Analysis Settings';toggle.title=inSetup?'Return to the existing analysis results':'View the settings used for this analysis';
 // Completed jobs cannot be rerun on the server. Keep the original inputs intact while reviewing them.
 const settings=$('settingsScroll');for(const input of qsa('input:not([type=file])',settings))input.readOnly=complete;for(const control of qsa('select,input[type=file],button',settings)){if(complete){if(!control.disabled){control.disabled=true;control.dataset.reviewLocked='true';}}else if(control.dataset.reviewLocked){control.disabled=false;delete control.dataset.reviewLocked;}}
 $('openDfdBuilder').disabled=state.busy||complete;
 if(complete)$('run').disabled=true;
}
function page(id){if(!state.available.has(id))return;if(['libraries','example'].includes(id)&&!['libraries','example'].includes(state.current))state.returnPage=state.current;state.current=id;$('brandBar').hidden=id==='domain';$('brandDomain').textContent=labels[state.domain];document.body.classList.toggle('domain-view',id==='domain');document.body.classList.toggle('results-view',['results','ai','report'].includes(id));document.body.classList.toggle('setup-view',id==='setup');document.body.classList.toggle('dfd-builder-view',id==='dfdBuilder');qsa('.page').forEach(p=>p.hidden=p.id!==id);$('logCard').hidden=id==='domain'||['libraries','example','dfdBuilder'].includes(id)||!state.job||state.job.status==='ready';renderActions();if(id==='results')requestAnimationFrame(sizeResultGraph);if(id==='setup')requestAnimationFrame(()=>fitDFD(dfdView.mode));if(id==='ai'){$('ai').append($('aiTabs'),$('aiBody'));renderAI();}if(id==='libraries')loadLibrary(state.library);if(id==='example'&&!$('exampleFrame').getAttribute('src'))$('exampleFrame').src='/example-report';window.scrollTo(0,0)}
function reset(){clearTimeout(state.poll);state.job=null;state.data=null;state.selection={};state.zoom=1;clearDFD();state.busy=false;state.available=new Set(['domain','setup','dfdBuilder','libraries','example']);$('run').disabled=true;$('finalize').disabled=false;setFileName('Choose a TM7 file');$('tm7').value='';$('target').value='';$('boundary').value='';updateDFDMatch();$('dfd').innerHTML='<div class="empty"><span>◇</span>Data Flow Diagram</div>';$('dfdCount').textContent='No TM7 file';$('outputFolder').value='web_output/';$('reportFrame').removeAttribute('src');$('resultReportFrame').removeAttribute('src');$('setupSave').replaceChildren();updateProgress({status:'ready',progress:0,message:'Ready',logs:[]});$('logCard').hidden=true;}
function chooseDomain(d){state.chosen=d;qsa('[data-domain]').forEach(b=>{const on=b.dataset.domain===d;b.classList.toggle('selected',on);b.setAttribute('aria-pressed',String(on))})}
qsa('[data-domain]').forEach(b=>b.onclick=()=>chooseDomain(b.dataset.domain));
$('start').onclick=()=>{if(state.busy)return;clearLibraryFiles();reset();state.domain=state.chosen;$('domainLabel').textContent=labels[state.domain];$('systemLabel').textContent=systemLabels[state.domain];$('systemResultTab').textContent='System-Level Review';$('mode').value='remote';$('depth').value='30';$('max_paths').value='500';$('provider').value='gpt';$('provider').onchange();renderLibSettings();page('setup')};
function confirmRestart(action){return !state.busy&&(!state.job||confirm(action+'? The current workspace will be cleared; saved result files will remain.'));}
$('changeDomain').onclick=()=>{if(!confirmRestart('Change domain'))return;chooseDomain(state.domain);clearLibraryFiles();reset();page('domain')};
$('resetAnalysis').onclick=()=>{if(!confirmRestart('Reset analysis'))return;chooseDomain(state.domain);$('start').click()};
// [Saved Results] Read a completed analysis from its saved files, without rerunning it.
$('closeSavedResults').onclick=()=>$('savedResultsDialog').close();
$('loadSavedResults').onclick=async()=>{
 if(state.busy)return;
 const dialog=$('savedResultsDialog'),host=$('savedResultsList');
 host.textContent='Loading…';dialog.showModal();
 try{
  const items=await api('/api/saved-results');
  if(!items.length){host.textContent='No completed results in web_output.';return}
  host.innerHTML=table(['Date / Time','Domain','Target','Mode',''],items.map((x,i)=>`<tr><td>${esc(x.date)}</td><td>${esc(labels[x.domain]||'Selected domain')}</td><td>${esc(x.target)}</td><td>${esc(x.mode)}</td><td><button type="button" class="secondary" data-saved-index="${i}">Open</button></td></tr>`));
  for(const b of qsa('[data-saved-index]',host)) b.onclick=async()=>{
   if(!confirmRestart('Load saved results'))return;
   const item=items[Number(b.dataset.savedIndex)];
   b.disabled=true;
   try{
    const job=await api('/api/load-result',{id:item.id,domain:state.domain});
    clearLibraryFiles();reset();state.domain=job.domain;chooseDomain(job.domain);
    $('domainLabel').textContent=labels[job.domain];$('systemLabel').textContent=systemLabels[job.domain];
    renderLibSettings();state.job=job;
    $('target').value=item.target||'';$('mode').value=item.mode||'remote';$('outputFolder').value=job.output_folder||'web_output/';
    if(job.dfd)initDFD();
    updateProgress(job);await loadResults();dialog.close();page('results');saveWorkspace();
   }catch(e){notify(e.message,true);b.disabled=false}
  };
 }catch(e){host.textContent=e.message}
};
$('switchWorkspace').onclick=()=>{if(state.busy||!hasCompletedResults())return;page(state.current==='setup'?'results':'setup');saveWorkspace()};
function setFileName(name){$('fileName').textContent=name;$('fileName').title=name}
function renderLibSettings(){const root=$('libSettings');root.innerHTML=Object.entries(libs).map(([k,v])=>{const file=({asset:'asset_to_threats',threat:'threat_to_tactic',av:'attack_vector_feasibility',dep:'dependency',impact:'impact_map'})[k]+'_'+state.domain+'.json';return `<div class="library-row"><label for="lib-${k}">${esc(v)}</label><div class="file-row"><span class="file-value" title="${esc(file)}">${esc(file)}</span><button type="button" class="secondary file-browse" aria-label="Browse ${esc(v)}">Browse</button><input hidden type="file" id="lib-${k}" accept=".json" data-lib="${k}"></div></div>`}).join('');qsa('.library-row',root).forEach(row=>{const input=qs('input',row),button=qs('button',row),name=qs('.file-value',row),original=name.textContent;button.onclick=()=>input.click();input.onchange=()=>{name.textContent=input.files[0]?.name||original;name.title=name.textContent;row.classList.toggle('custom-file',!!input.files[0]);saveLibraryFile(input)}})}
function b64(file){return new Promise((resolve,reject)=>{const r=new FileReader();r.onload=()=>resolve(r.result.split(',')[1]);r.onerror=reject;r.readAsDataURL(file)})}
function options(values,selected='',empty='Select'){return `<option value="">${esc(empty)}</option>`+values.map(v=>`<option value="${esc(v)}" ${v===selected?'selected':''}>${esc(v)}</option>`).join('')}
async function loadInput(file, {inputDomain=state.domain, showSetup=false}={}){
 if(state.busy||hasCompletedResults()||!file)return false;
 if(state.job&&state.job.status!=='ready'&&!confirm('Start a new analysis?'))return false;
 const before=$('fileName').textContent;
 state.busy=true;
 renderActions();
 setFileName('Loading…');
 try{
  const job=await api('/api/input',{domain:inputDomain,name:file.name,data:await b64(file)});
  const target=$('target').value,boundary=$('boundary').value;
  if(inputDomain!==state.domain){
   clearLibraryFiles();
   state.domain=inputDomain;
   chooseDomain(inputDomain);
   $('domainLabel').textContent=labels[inputDomain];
   $('systemLabel').textContent=systemLabels[inputDomain];
   renderLibSettings();
  }
  reset();
  $('target').value=target;
  $('boundary').value=boundary;
  state.job=job;
  setFileName(file.name);
  $('outputFolder').value='web_output/'+job.id+'/';
  $('run').disabled=false;
  if(showSetup)page('setup');
  initDFD();
  saveWorkspace();
  return true;
 }catch(e){
  setFileName(before);
  notify(e.message,true);
  return false;
 }finally{
  state.busy=false;
  renderActions();
 }
}
$('browseTM7').onclick=e=>{e.stopPropagation();if(!state.busy)$('tm7').click()};$('drop').onclick=()=>{if(!state.busy&&!hasCompletedResults())$('tm7').click()};$('tm7').onclick=e=>e.stopPropagation();$('tm7').onchange=e=>{if(e.target.files[0])loadInput(e.target.files[0])};$('drop').ondragover=e=>{e.preventDefault();$('drop').classList.add('drag')};$('drop').ondragleave=()=>$('drop').classList.remove('drag');$('drop').ondrop=e=>{e.preventDefault();$('drop').classList.remove('drag');if(e.dataTransfer.files[0])loadInput(e.dataTransfer.files[0])};
// Layout editing is local to the preview; the source TM7 and analysis inputs are unchanged.
const dfdView={original:null,model:null,base:null,camera:null,selected:null,drag:null,svg:null,mode:'width'};
const dfdCopy=v=>JSON.parse(JSON.stringify(v));
function clearDFD(){Object.assign(dfdView,{original:null,model:null,base:null,camera:null,selected:null,drag:null,svg:null,mode:'width'});$('dfd').style.removeProperty('height');$('resetLayout').disabled=true;$('expandDFD').disabled=true;$('zoomLevel').textContent='100%';qsa('[data-zoom]').forEach(b=>b.disabled=true)}
// Both DFD previews use the rendered scene bounds, including flow labels and loops.
function dfdBounds(model, svg){
 const all=[...model.nodes,...model.boundaries], pad=22;
 let x=all.length?Math.min(...all.map(n=>n.left)):0,y=all.length?Math.min(...all.map(n=>n.top)):0;
 let right=all.length?Math.max(...all.map(n=>n.left+n.width)):200,bottom=all.length?Math.max(...all.map(n=>n.top+n.height)):160;
 try{const b=qs('.dfd-scene',svg).getBBox();if(b.width&&b.height){x=Math.min(x,b.x);y=Math.min(y,b.y);right=Math.max(right,b.x+b.width);bottom=Math.max(bottom,b.y+b.height)}}catch{}
 return {x:x-pad,y:y-pad,w:Math.max(100,right-x+2*pad),h:Math.max(100,bottom-y+2*pad)};
}
function dfdFitBox(host,model,svg,mode='fit'){
 const width=host.clientWidth,height=host.clientHeight;if(!width||!height)return null;
 const b=dfdBounds(model,svg),ratio=width/height,w=mode==='width'?b.w:Math.max(b.w,b.h*ratio),h=w/ratio;
 return {x:b.x+(b.w-w)/2,y:mode==='width'&&h<b.h?b.y:b.y+(b.h-h)/2,w,h};
}
function dfdZoomBox(c,b,factor,point){
 const w=Math.max(b.w/8,Math.min(b.w*3,c.w*factor)),r=w/c.w,p=point||{x:c.x+c.w/2,y:c.y+c.h/2};
 return {x:p.x-(p.x-c.x)*r,y:p.y-(p.y-c.y)*r,w,h:c.h*r};
}
function dfdSetCamera(svg,c,base,level){
 if(!svg||!c||!base)return;
 svg.setAttribute('viewBox',`${c.x} ${c.y} ${c.w} ${c.h}`);
 level.textContent=Math.round(base.w/c.w*100)+'%';
}
function dfdCamera(){dfdSetCamera(dfdView.svg,dfdView.camera,dfdView.base,$('zoomLevel'))}
function fitDFD(mode='fit'){
 if(!dfdView.model||!dfdView.svg)return;
 const base=dfdFitBox($('dfd'),dfdView.model,dfdView.svg,mode);if(!base)return;
 dfdView.mode=mode;dfdView.base=base;dfdView.camera={...base};dfdCamera();
}
function worldPoint(e){const svg=dfdView.svg,p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(svg.getScreenCTM().inverse())}
function dfdElement(type,index){return (type==='boundary'?dfdView.model.boundaries:dfdView.model.nodes)[index]}
function updateDFDMatch(){for(const [id,items] of [['target',dfdView.model?.nodes],['boundary',dfdView.model?.boundaries]]){const input=$(id),v=input.value.trim(),note=$(id+'Match'),count=(items||[]).filter(n=>n.name===v).length;const status=!v||!items?'':count?'matched':'unmatched';input.dataset.match=status;note.dataset.match=status;note.textContent=!v?'':!items?'No TM7 file':count?`✓ ${count===1?'Matched':count+' matches'} in DFD`:'No exact match in DFD';}}
function dfdLabelLines(value,maxChars){
 const parts=String(value??'').split(/\s+/).flatMap(word=>word.match(new RegExp('.{1,'+maxChars+'}','gu'))||[]);
 const lines=[];let line='';
 for(const part of parts){if(line&&(line+' '+part).length>maxChars){lines.push(line);line=part}else line+=(line?' ':'')+part}
 if(line)lines.push(line);return lines;
}
function dfdFlowLabel(label,x,y){
 if(!label)return '';
 const lines=dfdLabelLines(label,26);
 return `<text class="dfd-edge-label" x="${x}" y="${y-(lines.length-1)*7}" text-anchor="middle" font-size="14" fill="#334155" stroke="#ffffff" stroke-width="3" paint-order="stroke">${lines.map((l,i)=>`<tspan x="${x}" dy="${i?15:0}">${esc(l)}</tspan>`).join('')}</text>`;
}
function renderDFDScene(svg,{nodes,boundaries:bs,flows},{selection=null,targetName='',boundaryName='',marker='dfdArrow',editable=false}={}){const by=Object.fromEntries(nodes.map(n=>[n.guid,n])),order=new Map(nodes.map((n,i)=>[n.guid,i])),center=n=>[n.left+n.width/2,n.top+n.height/2];let markup='';const selected=(type,i)=>selection?.type===type&&selection?.index===i;const handle=(n,type,i)=>selected(type,i)?`<rect class="resize-handle" data-kind="${type}" data-index="${i}" data-resize="true" x="${n.left+n.width-5}" y="${n.top+n.height-5}" width="10" height="10" rx="1" fill="#176e80" stroke="white" stroke-width="1.2"/>`:'';
for(const [i,b] of [...bs.entries()].sort((a,b)=>b[1].width*b[1].height-a[1].width*a[1].height))markup+=`<g class="dfd-boundary" data-kind="boundary" data-index="${i}" ${editable?'tabindex="0"':''} aria-label="${esc(b.name)}"><rect x="${b.left}" y="${b.top}" width="${b.width}" height="${b.height}" rx="8" fill="${b.name===boundaryName?'#fce6bb':'#eaf4f7'}" fill-opacity="${b.name===boundaryName?.58:.45}" stroke="${b.name===boundaryName?'#b77916':selected('boundary',i)?'#176e80':'#7298a6'}" stroke-width="${b.name===boundaryName||selected('boundary',i)?3:1.8}" stroke-dasharray="8 5"/><text x="${b.left+10}" y="${b.top+18}" font-size="14" font-weight="600" fill="${b.name===boundaryName?'#945d10':'#356b76'}">${esc(b.name)}</text><title>${esc(b.name)}</title></g>`;
const group=new Map();for(const f of flows){const key=[f.source_guid,f.target_guid].sort().join('|');if(!group.has(key))group.set(key,[]);group.get(key).push(f)}
function border(n,dx,dy){let a=Math.max(n.width/2,1),b=Math.max(n.height/2,1);return n.stencil_type==='StencilEllipse'?1/Math.sqrt((dx/a)**2+(dy/b)**2||1):1/Math.max(Math.abs(dx)/a,Math.abs(dy)/b,0.00001)}
for(const f of flows){let a=by[f.source_guid],b=by[f.target_guid];if(!a||!b)continue;let [x,y]=center(a),[u,v]=center(b),dx=u-x,dy=v-y,len=Math.hypot(dx,dy);if(!len){const r=Math.max(a.width,a.height)/2;markup+=`<path d="M${x+r*.7} ${y-r*.7} C${x+r*2} ${y-r*2} ${x+r*2} ${y+r*2} ${x+r*.7} ${y+r*.7}" fill="none" stroke="#576b80" stroke-width="1.9" marker-end="url(#${marker})"><title>${esc(f.label||'')}</title></path>`;markup+=dfdFlowLabel(f.label,x+r*1.8,y-r*1.2);continue}let g=group.get([f.source_guid,f.target_guid].sort().join('|')),offset=(g.indexOf(f)-(g.length-1)/2)*52*(order.get(f.source_guid)<order.get(f.target_guid)?1:-1),cx=(x+u)/2-dy/len*offset,cy=(y+v)/2+dx/len*offset;let s=border(a,cx-x,cy-y),t=border(b,cx-u,cy-v),x1=x+(cx-x)*s,y1=y+(cy-y)*s,x2=u+(cx-u)*t,y2=v+(cy-v)*t;markup+=`<path class="dfd-flow" d="M${x1} ${y1} Q${cx} ${cy} ${x2} ${y2}" fill="none" stroke="#576b80" stroke-width="1.9" marker-end="url(#${marker})"><title>${esc(f.label||'')}</title></path>`;// Stagger labels along near-vertical parallel edges so both directions remain legible.
let spread=g.length>1&&Math.abs(dy)>Math.abs(dx)*.6?Math.min(.24,Math.max(0,(len-100)/len*.42)):0;
let position=g.length>1?(g.indexOf(f)/(g.length-1)*2-1)*spread:0;
let q=.5+position*(order.get(f.source_guid)<order.get(f.target_guid)?1:-1),p=1-q;
markup+=dfdFlowLabel(f.label,p*p*x1+2*p*q*cx+q*q*x2,p*p*y1+2*p*q*cy+q*q*y2-5)}
for(const [i,n] of nodes.entries()){let [x,y]=center(n),w=Math.max(20,n.width),h=Math.max(15,n.height),target=n.name===targetName,active=selected('node',i),stroke=target?'#dc2626':active?'#176e80':'#64778a',fill=target?'#fee2e2':'#fff',sw=active||target?3:1.8,shape=n.stencil_type==='StencilEllipse'?`<ellipse cx="${x}" cy="${y}" rx="${w/2}" ry="${h/2}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`:`<rect x="${n.left}" y="${n.top}" width="${w}" height="${h}" rx="${n.stencil_type==='StencilRectangle'?3:0}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`;if(n.stencil_type==='StencilParallelLines')shape+=`<path d="M${n.left+5} ${n.top+5}H${n.left+w-5}M${n.left+5} ${n.top+h-5}H${n.left+w-5}" stroke="${stroke}"/>`;const ellipse=n.stencil_type==='StencilEllipse';
let font=15,lines=[];
for(;font>=9;font--){
 const maxChars=Math.max(4,Math.floor((w*(ellipse?.76:.90)-8)/(font*.59)));
 if(font>9&&String(n.name).split(/\s+/).some(word=>word.length>maxChars))continue;
 lines=dfdLabelLines(n.name,maxChars);
 if(lines.length*font*1.15<=h*(ellipse?.72:.85)||font===9)break;
}
let lh=font*1.15;markup+=`<g class="dfd-node" data-kind="node" data-index="${i}" data-node="${esc(n.guid)}" ${editable?'tabindex="0"':''} aria-label="${esc(n.name)}">${shape}<title>${esc(n.name)}</title><text x="${x}" y="${y-(lines.length-1)*lh/2+font*.32}" text-anchor="middle" font-size="${font}" fill="#192433" font-weight="600">${lines.map((l,j)=>`<tspan x="${x}" dy="${j?lh:0}">${esc(l)}</tspan>`).join('')}</text></g>`}
if(selection){
 const {type,index}=selection,item=(type==='boundary'?bs:nodes)[index];
 if(item)markup+=handle(item,type,index);
}
qs('.dfd-scene',svg).innerHTML=markup;
}

function renderDFD(){
 updateDFDMatch();
 if(!dfdView.model||!dfdView.svg)return;
 renderDFDScene(dfdView.svg,dfdView.model,{
  selection:dfdView.selected,targetName:$('target').value.trim(),
  boundaryName:$('boundary').value.trim(),editable:true,
 });
 const {nodes,flows,boundaries:bs}=dfdView.model;
$('dfdCount').textContent=`${nodes.length} assets · ${flows.length} data flows · ${bs.length} trust boundaries`;
}
function zoomDFD(factor,point){if(!dfdView.camera)return;dfdView.camera=dfdZoomBox(dfdView.camera,dfdView.base,factor,point);dfdCamera()}
function dfdSvg(marker,label,editable=false){
 return `<svg xmlns="http://www.w3.org/2000/svg" aria-label="${esc(label)}" role="${editable?'group':'img'}"><defs><marker id="${marker}" class="dfd-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0 0L7 3L0 6Z" fill="#576b80"/></marker></defs><g class="dfd-scene"></g></svg>`;
}
function initDFD(){const d=state.job?.dfd;if(!d)return;dfdView.original=dfdCopy(d);dfdView.model=dfdCopy(d);dfdView.selected=null;const host=$('dfd');host.innerHTML=dfdSvg('dfdArrow','Editable data flow diagram',true);const svg=dfdView.svg=qs('svg',host);$('resetLayout').disabled=false;$('expandDFD').disabled=false;qsa('[data-zoom]').forEach(b=>b.disabled=false);renderDFD();fitDFD('fit');
svg.onpointerdown=e=>{if(e.button!==0||!dfdView.camera)return;e.preventDefault();let el=e.target.closest('[data-kind]'),p=worldPoint(e),c=dfdView.camera;let drag={id:e.pointerId,clientX:e.clientX,clientY:e.clientY,camera:{...c},start:p};if(el){const type=el.dataset.kind,index=+el.dataset.index,n=dfdElement(type,index);dfdView.selected={type,index};Object.assign(drag,{type,index,resize:!!el.dataset.resize,initial:{left:n.left,top:n.top,width:n.width,height:n.height}});if(type==='boundary'&&!drag.resize)drag.children=dfdView.model.nodes.filter(a=>a.left>=n.left&&a.top>=n.top&&a.left+a.width<=n.left+n.width&&a.top+a.height<=n.top+n.height).map(a=>({node:a,left:a.left,top:a.top}));renderDFD()}else{dfdView.selected=null;renderDFD();drag.type='pan'}dfdView.drag=drag;svg.setPointerCapture(e.pointerId);svg.classList.add('dragging')};
svg.onpointermove=e=>{let d=dfdView.drag;if(!d||d.id!==e.pointerId)return;if(d.type==='pan'){const scale=d.camera.w/svg.clientWidth;dfdView.camera={...d.camera,x:d.camera.x-(e.clientX-d.clientX)*scale,y:d.camera.y-(e.clientY-d.clientY)*scale};dfdCamera();return}const p=worldPoint(e),dx=p.x-d.start.x,dy=p.y-d.start.y,n=dfdElement(d.type,d.index);if(d.resize){n.width=Math.max(45,d.initial.width+dx);n.height=Math.max(32,d.initial.height+dy)}else{n.left=d.initial.left+dx;n.top=d.initial.top+dy;for(const a of d.children||[]){a.node.left=a.left+dx;a.node.top=a.top+dy}}renderDFD()};
const end=e=>{if(dfdView.drag?.id!==e.pointerId)return;dfdView.drag=null;svg.classList.remove('dragging');if(svg.hasPointerCapture(e.pointerId))svg.releasePointerCapture(e.pointerId)};svg.onpointerup=end;svg.onpointercancel=end;svg.onlostpointercapture=end;
svg.ondblclick=e=>{let el=e.target.closest('[data-kind]');if(el){let n=dfdElement(el.dataset.kind,+el.dataset.index);detail(n.name,n)}};svg.onkeydown=e=>{let el=e.target.closest('[data-kind]');if(!el)return;let type=el.dataset.kind,index=+el.dataset.index,n=dfdElement(type,index);if(e.key==='Enter'){detail(n.name,n);return}let move={ArrowLeft:[-5,0],ArrowRight:[5,0],ArrowUp:[0,-5],ArrowDown:[0,5]}[e.key];if(move){e.preventDefault();n.left+=move[0];n.top+=move[1];dfdView.selected={type,index};renderDFD();qs(`[data-kind="${type}"][data-index="${index}"]`,svg)?.focus()}};
svg.addEventListener('wheel',e=>{e.preventDefault();zoomDFD(e.deltaY>0?1.12:1/1.12,worldPoint(e))},{passive:false});}
qsa('[data-zoom]').forEach(b=>b.onclick=()=>{const op=b.dataset.zoom;if(op==='fit'||op==='width')fitDFD(op);else zoomDFD(op==='in'?1/1.2:1.2)});$('target').oninput=renderDFD;$('boundary').oninput=renderDFD;
$('resetLayout').onclick=()=>{if(!dfdView.original)return;dfdView.model=dfdCopy(dfdView.original);dfdView.selected=null;renderDFD();fitDFD('fit')};
$('expandDFD').onclick=async()=>{const card=$('diagramCard');if(document.fullscreenElement){await document.exitFullscreen();return}if(card.classList.contains('expanded')){card.classList.remove('expanded');$('expandDFD').textContent='Full screen';fitDFD('fit');return}try{await card.requestFullscreen()}catch{card.classList.add('expanded');$('expandDFD').textContent='Exit full screen';fitDFD('fit')}};
document.addEventListener('fullscreenchange',()=>{$('expandDFD').textContent=document.fullscreenElement===$('diagramCard')?'Exit full screen':'Full screen';if(state.current==='setup')fitDFD('fit')});window.addEventListener('resize',()=>{if(state.current==='setup'&&dfdView.model)fitDFD(dfdView.mode)});
if(typeof ResizeObserver!=='undefined')new ResizeObserver(()=>{if(state.current==='setup'&&dfdView.model)fitDFD(dfdView.mode)}).observe($('dfd'));
$('provider').onchange=()=>{const p=$('provider').value;$('model').value={gemini:'gemini-3.1-flash-lite-preview',gpt:'gpt-6-luna',ollama:'llama3.1:8b'}[p];$('keyLabel').textContent=p==='ollama'?'Base URL':'AI API Key';$('key').type=p==='ollama'?'text':'password';$('key').value='';$('key').placeholder=p==='ollama'?'http://localhost:11434/v1/':'Optional';$('apiStatus').textContent=''};
$('test').onclick=async()=>{const b=$('test');b.disabled=true;$('apiStatus').textContent='Testing…';try{const r=await api('/api/test',{provider:$('provider').value,model:$('model').value,key:$('key').value});$('apiStatus').textContent='Connection OK: '+r.message}catch(e){$('apiStatus').textContent=e.message;notify(e.message,true)}finally{b.disabled=false}};
function formatElapsed(seconds){let n=Math.max(0,Math.floor(Number(seconds)||0));return [Math.floor(n/3600),Math.floor(n/60)%60,n%60].map(v=>String(v).padStart(2,'0')).join(':')}
function updateProgress(j){$('analysisTimeLabel').textContent=['complete','partial'].includes(j.status)?'Total Time':'Elapsed Time';$('elapsedTime').textContent=formatElapsed(j.elapsed_seconds);const percent=Math.max(0,Math.min(100,Number(j.progress)||0));$('logCard').dataset.status=j.status||'ready';$('bar').style.width=percent+'%';$('percent').textContent=percent+'%';$('progressTrack').setAttribute('aria-valuenow',String(percent));$('progressText').textContent=j.message||'Ready';const log=$('logs'),nextLog=j.logs?.filter(Boolean).join('\n')||'Ready';if(log.textContent!==nextLog){const priorTop=log.scrollTop,follow=log.scrollHeight-log.clientHeight-priorTop<28;log.textContent=nextLog;log.scrollTop=follow?log.scrollHeight:priorTop;}$('logCard').hidden=state.current==='domain'||['libraries','example','dfdBuilder'].includes(state.current)||j.status==='ready';renderActions();}
$('run').onclick=async()=>{if(!state.job||state.busy)return;if(!$('target').value.trim()){ $('target').focus();return notify('Please enter a Target Asset name.',true)}if(!$('boundary').value.trim()){ $('boundary').focus();return notify('Please enter a Trust Boundary.',true)}state.busy=true;renderActions();$('run').disabled=true;try{let cfg={id:state.job.id,libraries:{},output_folder:$('outputFolder').value};for(const k of ['target','boundary','mode','depth','max_paths','provider','model','key'])cfg[k]=$(k).value;for(const f of qsa('[data-lib]'))if(f.files[0])cfg.libraries[f.dataset.lib]={data:await b64(f.files[0]),name:f.files[0].name};state.job=await api('/api/run',cfg);updateProgress(state.job);poll()}catch(e){state.busy=false;renderActions();$('run').disabled=false;notify(e.message,true)}};
async function poll(){try{state.job=await api('/api/job/'+state.job.id);if(state.job.output_folder)$('outputFolder').value=state.job.output_folder;updateProgress(state.job);if(state.job.status==='running'){state.poll=setTimeout(poll,900);return}state.busy=false;if(state.job.status==='mapping'){$('finalize').disabled=false;state.hierarchy=await api('/api/hierarchy/'+state.domain);for(const e of state.job.elements)if(!state.selection[e.asset_guid])state.selection[e.asset_guid]=[emptyEntry()];state.available.add('mapping');renderMapping();page('mapping')}else if(['complete','partial'].includes(state.job.status)){await loadResults();page('results')}else if(state.job.status==='error'){renderActions();$('run').disabled=false;$('finalize').disabled=false;notify(state.job.message,true)}}catch(e){state.busy=false;renderActions();notify(e.message,true);$('run').disabled=false;$('finalize').disabled=false}}
function metric(name,value){return `<div class="metric"><small>${esc(name)} :</small><strong>${esc(value)}</strong></div>`}
function mappingMetrics(){let e=state.job?.elements||[],n=e.filter(x=>x.type==='node').length,m=Object.values(state.selection).filter(arr=>arr.some(x=>x.category&&x.asset_type&&x.asset_kind)).length;$('mappingMetrics').innerHTML=metric('Nodes (Assets)',n)+metric('Edges (Data Flows)',e.length-n)+metric('Configured Elements',m)}
const emptyEntry=()=>({category:'',asset_type:'',asset_kind:'',asset_kind_detail:'',asset_properties:[]});
function mappingCWEs(e){let k=state.hierarchy[e.category]?.[e.asset_type]?.kinds?.[e.asset_kind]||{},p=k.properties||{};let cs=k.source==='CWE-1000'?[...(k.cwes||[]),...(k.emb3d_extra_cwes||[])]:k.source==='EMB3D'?(e.asset_properties.length?e.asset_properties:Object.keys(p)).flatMap(x=>p[x]?.cwes||[]):[];return [...new Set(cs.map(x=>String(x.id||'').trim()).filter(Boolean))]}
function mapCounts(box,id){const entries=state.selection[id]||[],filled=entries.filter(e=>e.category.trim()&&e.asset_type.trim()&&e.asset_kind.trim());qs('.mapping-count',box).textContent=`Categories: ${filled.length}/${entries.length} · Union CWE: ${new Set(filled.flatMap(mappingCWEs)).size}`;}
function renderMapping(){
 const search=$('mapSearch').value.trim().toLowerCase(),elements=state.job.elements||[],root=$('mapList');
 mappingMetrics();root.replaceChildren();
 const groups=[{key:'node',title:'Nodes',elements:elements.filter(e=>e.type==='node')},{key:'edge',title:'Edges',elements:elements.filter(e=>e.type!=='node')}];
 for(const group of groups){
  const column=document.createElement('section');column.className='mapping-column';column.dataset.kind=group.key;
  const visible=group.elements.filter(e=>e.name.toLowerCase().includes(search));
  column.innerHTML=`<div class="mapping-column-head"><h3>${group.title} <span class="mapping-group-count">(${search?visible.length+' / ':''}${group.elements.length})</span></h3></div><div class="mapping-items"></div>`;
  const items=qs('.mapping-items',column);root.append(column);
  for(const el of visible){
   const idx=elements.indexOf(el),id=el.asset_guid,box=document.createElement('div');box.className='mapitem';
   box.innerHTML=`<div class="maphead"><div class="mapping-identity"><span class="muted small">#${idx+1}</span> <strong>${esc(el.name)}</strong> ${phase(el.phase)}</div><div class="tools"><span class="mapping-count muted small"></span><button type="button" class="secondary add">+ Add Category</button></div></div><div class="entries"></div>`;
   qs('.add',box).onclick=()=>{(state.selection[id]??=[]).push(emptyEntry());drawEntries(box,id);mappingMetrics()};items.append(box);drawEntries(box,id);
  }
  if(!visible.length)items.innerHTML=`<div class="mapping-empty muted">No ${group.title.toLowerCase()}${search?' matching the search':''}.</div>`;
 }
}
// Shared property hierarchy for all domains. Preserve source keys for analysis.
// A sub-property can depend only on a parent present in the selected Kind.
function propertyTree(properties){
 const entries=Object.entries(properties||{}).map(([key,value])=>({key,pid:String(value?.pid||key.split(':')[0]).trim(),isSub:value?.is_sub===true,parent:null,children:[]}));
 for(const node of entries){
  if(!node.isSub)continue;
  const parents=entries.filter(p=>p!==node&&p.pid&&node.pid.length>p.pid.length&&node.pid.startsWith(p.pid)).sort((a,b)=>b.pid.length-a.pid.length);
  if(parents.length&&(!parents[1]||parents[1].pid.length!==parents[0].pid.length)){node.parent=parents[0];node.parent.children.push(node)}
 }
 return entries.filter(n=>!n.parent).sort((a,b)=>Number(b.children.length>0)-Number(a.children.length>0));
}
function propertyMarkup(nodes,selected){
 return nodes.map(n=>`<div class="property-node${n.children.length?' has-children':''}"><label class="property-option"${n.isSub&&!n.parent?' title="Sub-property: parent is not listed for this Kind"':''}><input type="checkbox" value="${esc(n.key)}" ${selected.includes(n.key)?'checked':''}><span>${esc(n.key.replace(/\s*\(↳sub\)\s*$/i,''))}${n.isSub&&!n.parent?'<small class="property-sub">Sub</small>':''}</span></label>${n.children.length?`<div class="property-children">${propertyMarkup(n.children,selected)}</div>`:''}</div>`).join('');
}
function syncPropertyTree(root){
 function visit(node,enabled){const check=qs(':scope > .property-option input',node);check.disabled=!enabled;if(!enabled)check.checked=false;node.classList.toggle('property-disabled',!enabled);for(const child of qsa(':scope > .property-children > .property-node',node))visit(child,enabled&&check.checked)}
 for(const node of qsa(':scope > .property-node',root))visit(node,true);
}
function drawEntries(box,id){const root=qs('.entries',box),h=state.hierarchy;root.innerHTML='';(state.selection[id]||[]).forEach((entry,i)=>{const cat=entry.category,typ=entry.asset_type,knd=entry.asset_kind,types=h[cat]||{},kinds=types[typ]?.kinds||{},props=Object.keys(kinds[knd]?.properties||{});let div=document.createElement('div');div.className='entry';div.innerHTML=`<label>Category<input data-key="category" list="cats-${esc(id)}-${i}" value="${esc(cat)}"><datalist id="cats-${esc(id)}-${i}">${Object.keys(h).map(t=>`<option value="${esc(t)}">`).join('')}</datalist></label><label>Type<input data-key="asset_type" list="types-${esc(id)}-${i}" value="${esc(typ)}" ${cat?'':'disabled'}><datalist id="types-${esc(id)}-${i}">${Object.keys(types).map(t=>`<option value="${esc(t)}">`).join('')}</datalist></label><label>Kind<input data-key="asset_kind" list="kinds-${esc(id)}-${i}" value="${esc(knd)}" ${typ?'':'disabled'}><datalist id="kinds-${esc(id)}-${i}">${Object.keys(kinds).map(t=>`<option value="${esc(t)}">`).join('')}</datalist></label><label>Detail<input data-key="asset_kind_detail" value="${esc(entry.asset_kind_detail)}" ${knd?'':'disabled'}></label><div class="entry-footer"><details ${entry.asset_properties.length?'open':''}><summary>Properties (${entry.asset_properties.length}) · ${esc(kinds[knd]?.source||'—')}</summary><div class="property-tools tools" ${props.length?'':'hidden'}><button type="button" class="secondary select-props">Select All</button><button type="button" class="secondary clear-props">Deselect All</button></div><div class="checks">${props.length?propertyMarkup(propertyTree(kinds[knd]?.properties),entry.asset_properties):'<span class="muted small">No properties.</span>'}</div></details><div class="entry-cwe"><span class="muted small">CWE:</span><strong class="cwe-number">${mappingCWEs(entry).length}</strong></div><button type="button" class="iconbutton remove" title="Remove category" aria-label="Remove category">×</button></div>`;qsa('[data-key]',div).forEach(input=>input.onchange=()=>{const k=input.dataset.key;entry[k]=input.value;if(k==='category'){entry.asset_type='';entry.asset_kind='';entry.asset_kind_detail='';entry.asset_properties=[]}if(k==='asset_type'){entry.asset_kind='';entry.asset_kind_detail='';entry.asset_properties=[]}if(k==='asset_kind'){entry.asset_kind_detail='';entry.asset_properties=[]}if(k!=='asset_kind_detail')drawEntries(box,id);mappingMetrics()});const changed=()=>{syncPropertyTree(qs('.checks',div));entry.asset_properties=qsa('input[type=checkbox]:checked',div).map(c=>c.value);qs('summary',div).textContent=`Properties (${entry.asset_properties.length}) · ${kinds[knd]?.source||'—'}`;qs('.cwe-number',div).textContent=mappingCWEs(entry).length;mapCounts(box,id)};qsa('input[type=checkbox]',div).forEach(c=>c.onchange=changed);qs('.select-props',div).onclick=()=>{qsa('input[type=checkbox]',div).forEach(c=>c.checked=true);changed()};qs('.clear-props',div).onclick=()=>{qsa('input[type=checkbox]',div).forEach(c=>c.checked=false);changed()};qs('.remove',div).onclick=()=>{state.selection[id].splice(i,1);if(!state.selection[id].length)state.selection[id].push(emptyEntry());drawEntries(box,id);mappingMetrics()};root.append(div);changed()});mapCounts(box,id)}
$('resetMapping').onclick=()=>{if(state.busy||!confirm('Reset all asset categories?'))return;state.selection=Object.fromEntries(state.job.elements.map(e=>[e.asset_guid,[emptyEntry()]]));renderMapping()};$('cancelMapping').onclick=()=>{if(state.busy)return;page('setup');$('run').disabled=true;};
$('mapSearch').oninput=renderMapping;$('finalize').onclick=async()=>{if(state.busy)return;state.busy=true;renderActions();$('finalize').disabled=true;try{state.job=await api('/api/finalize',{id:state.job.id,selections:state.selection});updateProgress(state.job);poll()}catch(e){state.busy=false;renderActions();$('finalize').disabled=false;notify(e.message,true)}};
function reportPreview(url){return url+(url.includes('?')?'&':'?')+'view=embedded&theme='+(document.documentElement.dataset.workspaceTheme==='light'?'light':'dark')}
function link(url,label,download=false){return url?`<a class="secondary" href="${esc(url)}" ${download?'download':'target="_blank" rel="noopener"'}>${esc(label)}</a>`:''}
async function loadResults(){state.data=await api('/api/result/'+state.job.id);let {raw,full,files,ai}=state.data;for(let p of ['results','ai','report'])state.available.add(p);$('resultContext').textContent=`${raw.target_asset_name||''} · ${raw.mode||''} · ${raw.boundary_name||''}`;$('setupSave').innerHTML=link(files.json,'Save JSON',true)+link(files.csv,'Save CSV',true);$('exports').innerHTML=link(files.saved,'Save Result',true)+link(files.json,'Save JSON',true)+link(files.csv,'Save CSV',true)+link(files.pdf,'Open PDF ↗')+ (files.report?`<a class="primary" href="${esc(files.report)}" target="_blank" rel="noopener">Open Report ↗</a>`:'');$('metrics').innerHTML=metric('Assets / Data Flows',full.assets?.length||0)+metric('Attack Paths',full.attack_paths?.length||0);qs('[data-tab=paths]').textContent=`Attack Paths (${full.attack_paths?.length||0})`;$('reportLinks').innerHTML=link(files.report,'Open HTML ↗')+link(files.report,'HTML',true)+link(files.pdf,'PDF',true);if(files.report)$('reportFrame').src=reportPreview(files.report);$('aiExport').innerHTML=link(files.ai,'JSON',true);state.tab='assets';state.aiTab='system';state.query='';state.page=0;state.selectedResult=null;state.detailTab='cwe';state.aiSelected={};initResultGraph(files);renderResult();renderAI()}
qsa('[data-tab]').forEach(b=>b.onclick=()=>{state.tab=b.dataset.tab;state.query='';state.page=0;state.selectedResult=null;renderResult()});
function table(headers,rows){
 const layouts={
  'Path ID|Related Assets|Threats|Final Target|Path Summary':['paths',[6,27,6,11,50]],
  'Type|Asset / Data Flow|Phase|Category|Kind|Properties|CWE|Threats':['assets',[7,34,8,15,18,8,5,5]],
  'UKC Phase|Asset Name|Threat ID|Tactic|Threat Name':['path-detail',[12,25,13,20,30]],
  'ID|Weakness Name|Description':['cwe',[11,29,60]],
  'TID|Threat Name|Tactic':['threats',[13,51,36]],
  'Category|Type|Kind|Detail|Properties|Source':['categories',[12,13,16,23,26,10]],
  'Path ID|Risk (asset/mode)|Narrative Summary':['system',[9,12,79]],
  'ID|Function Name|CS Goal|Safety|Financial|Operational|Privacy|Risk (asset/mode)':['functional',[7,42,10,8,8,9,8,8]]
 };
 const [kind,widths]=layouts[headers.join('|')]||['generic',null];
 return `<div class="tablewrap table-${kind}"><table>${widths?`<colgroup>${widths.map(w=>`<col style="width:${w}%">`).join('')}</colgroup>`:''}<thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
}
function searchPanel(title,placeholder){return `<div class="card-head"><h2>${esc(title)}</h2><input class="search" id="resultSearch" placeholder="${esc(placeholder)}" value="${esc(state.query)}"></div><div id="rows"></div>`}
function paged(items,render){const n=20,max=Math.max(1,Math.ceil(items.length/n));state.page=Math.min(state.page,max-1);const visible=items.slice(state.page*n,(state.page+1)*n);$('rows').innerHTML=render(visible)+`<div class="pagination"><span class="muted small">${items.length?state.page*n+1:0}–${Math.min((state.page+1)*n,items.length)} of ${items.length}</span><div class="tools"><button class="secondary" id="prev" ${state.page===0?'disabled':''}>Previous</button><span>${state.page+1} / ${max}</span><button class="secondary" id="next" ${state.page+1>=max?'disabled':''}>Next</button></div></div>`;$('prev').onclick=()=>{state.page--;renderResult()};$('next').onclick=()=>{state.page++;renderResult()}}
const contains=(x,q)=>JSON.stringify(x).toLowerCase().includes(q.toLowerCase());
let graphScale=1,graphMode='compact',graphBounds=null,graphNodes=[],graphEdges=[];
const graphColors={Entry:['#eff6ff','#3f6eb0'],In:['#ecfdf5','#27816c'],Through:['#fff1df','#c66a12'],Out:['#fee2e2','#dc2626']};
function sizeResultGraph(){
 const svg=$('graphSvg'),v=$('graphViewport');if(svg.hasAttribute('hidden')||!graphBounds||!v.clientWidth||!v.clientHeight)return;
 if(!graphBounds.trimmed){try{const b=svg.getBBox();if(b.width>0&&b.height>0){const margin=12;graphBounds={w:b.width+2*margin,h:b.height+2*margin,trimmed:true};svg.setAttribute('viewBox',`${b.x-margin} ${b.y-margin} ${graphBounds.w} ${graphBounds.h}`)}}catch{}}
 const {w,h}=graphBounds,pad=14,full=document.fullscreenElement===$('resultGraph')||$('resultGraph').classList.contains('expanded');
 if(!full){const ideal=(v.clientWidth-2*pad)*h/w+2*pad;v.style.height=Math.round(Math.max(210,Math.min(ideal,440,Math.max(250,window.innerHeight*.43))))+'px'}else v.style.removeProperty('height');
 const aw=Math.max(1,v.clientWidth-2*pad),ah=Math.max(1,v.clientHeight-2*pad);
 const fit=Math.min(aw/w,ah/h),base=graphMode==='width'?aw/w:fit;
 const scale=base*graphScale,rw=w*scale,rh=h*scale;
 svg.style.width=rw+'px';svg.style.height=rh+'px';
 svg.style.marginLeft=rw<=v.clientWidth?'auto':'0';svg.style.marginRight=rw<=v.clientWidth?'auto':'0';
 svg.style.marginTop=Math.max(0,Math.floor((v.clientHeight-rh)/2))+'px';svg.style.marginBottom='0';
 $('graphZoom').textContent=Math.round(graphScale*100)+'%';
}
function graphWords(name){let lines=[],line='';for(const word of String(name).split(/\s+/)){if(line&&(line+' '+word).length>15){lines.push(line);line=word}else line+=(line?' ':'')+word}if(line)lines.push(line);return lines}
function initResultGraph(files){const svg=$('graphSvg'),raw=state.data.raw||{},merged=raw.merged_dfd_subgraph||{},ns=merged.dfd_nodes||[],es=merged.dfd_edges||[];graphScale=1;graphMode='compact';graphNodes=[];graphEdges=[];graphBounds=null;svg.replaceChildren();svg.toggleAttribute('hidden',!ns.length);$('graphEmpty').hidden=!!ns.length;$('graphLinks').innerHTML=link(files.graph,'Original PNG ↗')+link(files.graph,'PNG',true);for(const k of ['gin','gout','gfit','gwhole','gfull'])$(k).disabled=!ns.length;if(!ns.length)return;
const map=new Map(ns.map(n=>[n.guid,n])),rank=new Map(),starts=(merged.start_asset_guids||[]).filter(g=>map.has(g)),queue=[...starts];for(const g of starts)rank.set(g,0);if(!queue.length){for(const n of ns)if(!es.some(e=>e.target_guid===n.guid)){rank.set(n.guid,0);queue.push(n.guid)}}if(!queue.length){queue.push(ns[0].guid);rank.set(ns[0].guid,0)}for(let i=0;i<queue.length;i++){let g=queue[i];for(const e of es)if(e.source_guid===g&&map.has(e.target_guid)&&!rank.has(e.target_guid)){rank.set(e.target_guid,rank.get(g)+1);queue.push(e.target_guid)}}for(const n of ns)if(!rank.has(n.guid))rank.set(n.guid,0);
const layers=new Map();for(const n of ns){let r=rank.get(n.guid);if(!layers.has(r))layers.set(r,[]);layers.get(r).push(n)}const cols=[...layers.keys()].sort((a,b)=>a-b),maxRows=Math.max(...[...layers.values()].map(x=>x.length));let w=Math.max(440,cols.length*310+40),h=Math.max(250,maxRows*182+56),by=new Map();cols.forEach((r,i)=>{let arr=layers.get(r);arr.sort((a,b)=>(a.top||0)-(b.top||0));arr.forEach((n,j)=>{const lines=graphWords(n.name||n.guid),phases=[...new Set((raw.nodes||[]).filter(x=>x.asset_guid===n.guid).map(x=>x.phase).filter(Boolean))].sort((a,b)=>['Entry','In','Through','Out'].indexOf(a)-['Entry','In','Through','Out'].indexOf(b));let item={...n,stencil_type:state.job?.dfd?.nodes?.find(x=>x.guid===n.guid)?.stencil_type||n.stencil_type,lines,phases,x:36+i*310,y:(h-arr.length*182)/2+j*182+18,w:146,h:146};by.set(n.guid,item);graphNodes.push(item)})});graphEdges=es.filter(e=>by.has(e.source_guid)&&by.has(e.target_guid));graphBounds={w,h};svg.setAttribute('viewBox',`0 0 ${w} ${h}`);let markup='<defs><marker id="agArrow" markerWidth="9" markerHeight="9" refX="8" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#778397"/></marker></defs>';
const edgeX=(n,right,offset=0)=>{const radius=n.w/2;const dx=n.stencil_type==='StencilEllipse'?Math.sqrt(Math.max(0,radius*radius-Math.min(radius-1,Math.abs(offset))**2)):radius;return n.x+radius+(right?dx:-dx)};const pairs=new Map();for(const e of graphEdges){let k=e.source_guid+'|'+e.target_guid;if(!pairs.has(k))pairs.set(k,[]);pairs.get(k).push(e)}for(const e of graphEdges){const a=by.get(e.source_guid),b=by.get(e.target_guid),forward=b.x>a.x,back=b.x<a.x,sy=a.y+a.h/2,ty=b.y+b.h/2,g=pairs.get(e.source_guid+'|'+e.target_guid),off=(g.indexOf(e)-(g.length-1)/2)*18;let d,lx,ly;if(forward){let x=edgeX(a,true,off),u=edgeX(b,false,off),mid=(x+u)/2;d=`M${x} ${sy+off} C${mid} ${sy+off} ${mid} ${ty+off} ${u-3} ${ty+off}`;lx=mid;ly=(sy+ty)/2+off-8}else if(back){let x=edgeX(a,false,off),u=edgeX(b,true,off),mid=(x+u)/2;d=`M${x} ${sy+off} C${mid} ${sy+off-28} ${mid} ${ty+off-28} ${u+3} ${ty+off}`;lx=mid;ly=(sy+ty)/2+off-25}else if(a===b){let x=a.x+a.w,y=sy;d=`M${x} ${y-10} C${x+50} ${y-55-off} ${x+50} ${y+55+off} ${x+3} ${y+10}`;lx=x+45;ly=y-30}else{let x=a.x+a.w,u=b.x+b.w,c=x+30+off;d=`M${x} ${sy} C${c} ${sy} ${c} ${ty} ${u+3} ${ty}`;lx=c;ly=(sy+ty)/2}markup+=`<path class="ag-edge" d="${d}" fill="none" stroke="#778397" stroke-width="1.6" marker-end="url(#agArrow)"><title>${esc(e.label||'')}</title></path>`;if(e.label)markup+=`<text class="ag-edge-label" x="${lx}" y="${ly}" text-anchor="middle" font-size="14" fill="#354155" stroke="#fbfcfe" stroke-width="5" paint-order="stroke">${esc(e.label)}</text>`}
for(const [i,n] of graphNodes.entries()){const target=n.name===raw.target_asset_name,[fill,stroke]=target?['#fee2e2','#dc2626']:(graphColors[n.phases.includes('Out')?'Out':n.phases[0]]||['#fff','#8190a4']),tag=n.phases.join(' · '),cx=n.x+n.w/2,cy=n.y+n.h/2,sw=target?2.8:1.8;let shape;if(n.stencil_type==='StencilEllipse'){shape=`<circle class="ag-shape" cx="${cx}" cy="${cy}" r="${n.w/2}" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`}else if(n.stencil_type==='StencilParallelLines'){const x=n.x,y=n.y,w=n.w,h=n.h,ry=14;shape=`<path class="ag-shape" d="M${x} ${y+ry} A${w/2} ${ry} 0 0 1 ${x+w} ${y+ry} V${y+h-ry} A${w/2} ${ry} 0 0 1 ${x} ${y+h-ry} Z" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/><ellipse cx="${cx}" cy="${y+ry}" rx="${w/2}" ry="${ry}" fill="none" stroke="${stroke}" stroke-width="${sw}"/>`}else{shape=`<rect class="ag-shape" x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" rx="0" fill="${fill}" stroke="${stroke}" stroke-width="${sw}"/>`}const textY=cy-(n.lines.length-1)*9-9;markup+=`<g class="ag-node" tabindex="0" role="button" data-ag="${i}" data-stencil="${esc(n.stencil_type)}" aria-label="${esc(n.name)}">${shape}<text x="${cx}" y="${textY}" text-anchor="middle" font-size="15" font-weight="650" fill="#223247">${n.lines.map((l,j)=>`<tspan x="${cx}" dy="${j?18:0}">${esc(l)}</tspan>`).join('')}</text><text x="${cx}" y="${textY+(n.lines.length-1)*18+23}" text-anchor="middle" font-size="13" font-weight="600" fill="${stroke}">${esc(tag)}</text><title>${esc(n.name)}${tag?' · '+esc(tag):''}</title></g>`}svg.innerHTML=markup;qsa('[data-ag]',svg).forEach(g=>{const show=()=>renderGraphNodeDetail(graphNodes[+g.dataset.ag],raw.nodes||[],by);g.onclick=show;g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();show()}}});requestAnimationFrame(sizeResultGraph)}
function graphZoom(f){graphScale=Math.max(.25,Math.min(8,graphScale*f));sizeResultGraph()}
$('gin').onclick=()=>graphZoom(1.25);$('gout').onclick=()=>graphZoom(.8);$('gfit').onclick=()=>{graphMode='width';graphScale=1;sizeResultGraph()};$('gwhole').onclick=()=>{graphMode='all';graphScale=1;sizeResultGraph()};$('gfull').onclick=async()=>{if(document.fullscreenElement){await document.exitFullscreen();return}const g=$('resultGraph');if(g.classList.toggle('expanded')){try{await g.requestFullscreen();g.classList.remove('expanded')}catch{}}$('gfull').textContent=g.classList.contains('expanded')?'Exit full screen':'Full screen';sizeResultGraph()};document.addEventListener('fullscreenchange',()=>{$('gfull').textContent=document.fullscreenElement===$('resultGraph')?'Exit full screen':'Full screen';sizeResultGraph()});window.addEventListener('resize',sizeResultGraph);
let graphDrag=null;const gv=$('graphViewport');gv.addEventListener('pointerdown',e=>{if(e.button!==0||e.target.closest('[data-ag]'))return;graphDrag={x:e.clientX,y:e.clientY,l:gv.scrollLeft,t:gv.scrollTop};gv.setPointerCapture(e.pointerId);gv.classList.add('dragging')});gv.addEventListener('pointermove',e=>{if(graphDrag){gv.scrollLeft=graphDrag.l+graphDrag.x-e.clientX;gv.scrollTop=graphDrag.t+graphDrag.y-e.clientY}});for(const ev of ['pointerup','pointercancel','lostpointercapture'])gv.addEventListener(ev,()=>{graphDrag=null;gv.classList.remove('dragging')});gv.addEventListener('wheel',e=>{if(e.ctrlKey){e.preventDefault();graphZoom(e.deltaY<0?1.1:1/1.1)}},{passive:false});
function renderResult(){qsa('[data-tab]').forEach(b=>b.classList.toggle('active',b.dataset.tab===state.tab));if(!state.data)return;const {full,raw,files}=state.data,root=$('resultBody'),isPaths=state.tab==='paths',isAI=['system','functional'].includes(state.tab),isReport=state.tab==='report';$('resultGraph').hidden=isAI||isReport;$('inlineDetail').hidden=true;$('resultAI').hidden=!isAI;$('resultReport').hidden=!isReport;root.hidden=isAI||isReport;requestAnimationFrame(sizeResultGraph);if(isAI){state.aiTab=state.tab;$('resultAI').append($('aiBody'));renderAI();return}if(isReport){const f=$('resultReportFrame');f.hidden=!files.report;$('resultReportEmpty').hidden=!!files.report;if(files.report&&f.getAttribute('src')!==reportPreview(files.report))f.src=reportPreview(files.report);return}
root.innerHTML=searchPanel(isPaths?'Attack Paths':'Threat Mapping Results',isPaths?'Search paths':'Search assets, CWEs, threats');const arr=isPaths?(full.attack_paths||[]):(full.assets||[]),items=arr.filter(x=>contains(x,state.query));paged(items,visible=>isPaths?table(['Path ID','Related Assets','Threats','Final Target','Path Summary'],visible.map(p=>`<tr data-result="${arr.indexOf(p)}" tabindex="0"><td>#${esc(p.path_id)}</td><td>${esc(display(p.all_assets))}</td><td>${esc(p.all_threats?.length||0)}</td><td>${esc(display(p.final_targets))}</td><td>${esc(cleanPathSummary(p.path_summary))}</td></tr>`)):table(['Type','Asset / Data Flow','Phase','Category','Kind','Properties','CWE','Threats'],visible.map(a=>`<tr data-result="${arr.indexOf(a)}" tabindex="0"><td>${esc(a.element_type)}</td><td><strong>${esc(a.name)}</strong></td><td>${phase(a.phase)}</td><td>${esc(display(a.category))}</td><td>${esc(display(a.asset_kind_full||a.asset_kind))}</td><td>${esc(a.asset_properties?.length||0)}</td><td>${esc(a.cwe_count)}</td><td>${esc(a.threat_count)}</td></tr>`)));const visibleRows=qsa('[data-result]',root);const select=r=>{state.selectedResult=+r.dataset.result;visibleRows.forEach(x=>{x.classList.toggle('selected-row',x===r);x.setAttribute('aria-selected',String(x===r))});renderInlineDetail(arr[state.selectedResult],isPaths)};visibleRows.forEach(r=>{r.onclick=()=>select(r);r.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(r)}}});let first=visibleRows.find(r=>+r.dataset.result===state.selectedResult)||visibleRows[0];if(first)select(first);$('resultSearch').oninput=e=>{const v=e.target.value,position=e.target.selectionStart;state.query=v;state.page=0;state.selectedResult=null;renderResult();$('resultSearch').focus();$('resultSearch').setSelectionRange(position,position)}}
// Local CVE review: display library records together without changing analysis inputs.
const reviewCveCatalogs=new Map(),reviewCveRequests=new Map();
function mergeReviewCves(item,hierarchy,mapped){
  const rows=new Map();
  for(const entry of mapped||[]){
    const v=typeof entry==='string'?{id:entry}:entry;
    if(!v||typeof v!=='object')continue;
    const id=String(v.id||v.cve_id||'').trim().toUpperCase();
    if(/^CVE-\d{4}-\d{4,}$/.test(id))rows.set(id,{...v,id});
  }
  return Array.from(rows.values());
}
function reviewCveRows(item,mapped){
  const domain=state.domain, catalog=reviewCveCatalogs.get(domain);
  if(catalog)return mergeReviewCves(item,catalog,mapped);
  if(!reviewCveRequests.has(domain)){
    // This reads the bundled local hierarchy JSON; no external CVE API call.
    const request=api('/api/hierarchy/'+domain).then(data=>{
      reviewCveCatalogs.set(domain,data||{});
    }).catch(()=>{reviewCveCatalogs.set(domain,{});});
    reviewCveRequests.set(domain,request);
  }
  const selected=state.selectedResult,tab=state.tab,data=state.data;
  reviewCveRequests.get(domain).then(()=>{
    if(state.domain===domain&&state.selectedResult===selected&&state.tab===tab&&state.data===data&&!$('inlineDetail').hidden)
      renderInlineDetail(item,false);
  });
  return mergeReviewCves(item,null,mapped);
}
function renderInlineDetail(item,isPaths){const r=$('inlineDetail');r.hidden=!item;if(!item)return;const cell=x=>`<td>${esc(display(x))}</td>`;if(isPaths){const rows=(item.cycles||[]).flatMap((c,i)=>['entry','in','through','out'].flatMap(k=>(c[k]||[]).map(n=>`<tr><td>${phase(n.ukc_phase||k)}</td>${cell(n.asset||n.asset_name)}${cell(n.threat_id)}${cell(n.tactic)}${cell(n.threat_name)}</tr>`)));r.innerHTML=`<div class="card-head"><h2>Attack Path #${esc(item.path_id)}</h2></div><p class="path-summary">${esc(cleanPathSummary(item.path_summary))}</p>${table(['UKC Phase','Asset Name','Threat ID','Tactic','Threat Name'],rows)}<div class="inline-path-flow">${pathCycles(item)}</div>`;return}const cw=item.cwes||[],th=item.threats||[],mappedCves=item.cves?.length?item.cves:cw.flatMap(c=>(c.cves||[]).map(v=>typeof v==='string'?{id:v}:v)),cveRows=reviewCveRows(item,mappedCves);if(state.detailTab==='cve'&&!cveRows.length)state.detailTab='categories';r.innerHTML=`<div class="card-head"><h2>${esc(item.name)}</h2></div><div class="tabs detail-tabs"><button data-detailtab="categories" class="${state.detailTab==='categories'?'active':''}">Categories (${item.categories?.length||0})</button><button data-detailtab="cwe" class="${state.detailTab==='cwe'?'active':''}">CWE (${cw.length})</button>${cveRows.length?`<button data-detailtab="cve" class="${state.detailTab==='cve'?'active':''}">CVE (${cveRows.length})</button>`:''}<button data-detailtab="threats"  class="${state.detailTab==='threats'?'active':''}">Threats (${th.length})</button></div><div id="inlineTable"></div>`;function draw(){let isCWE=state.detailTab==='cwe';qsa('[data-detailtab]',r).forEach(b=>b.classList.toggle('active',b.dataset.detailtab===state.detailTab));$('inlineTable').innerHTML=state.detailTab==='categories'?table(['Category','Type','Kind','Detail','Properties','Source'],(item.categories||[]).map(c=>`<tr>${cell(c.category)}${cell(c.asset_type)}${cell(c.asset_kind)}${cell(c.asset_kind_detail)}${cell(c.asset_properties)}${cell(c.source)}</tr>`)):state.detailTab==='cve'?table(['ID','Name','Description'],cveRows.map(v=>`<tr>${cell(v.id||v.cve_id)}${cell(v.name||v.title)}${cell(v.description||v.desc)}</tr>`)):isCWE?table(['ID','Weakness Name','Description'],cw.map(c=>`<tr>${cell(String(c.id||'').startsWith('CWE-')?c.id:'CWE-'+(c.id||''))}${cell(c.name)}${cell(c.desc)}</tr>`)):table(['TID','Threat Name','Tactic'],th.map(t=>`<tr>${cell(t.tid)}${cell(t.name)}${cell(t.tactics?.length?t.tactics:t.tactic)}</tr>`))}qsa('[data-detailtab]',r).forEach(b=>b.onclick=()=>{state.detailTab=b.dataset.detailtab;draw()});draw()}
function tree(obj){const root=document.createElement('div');root.className='tree';function add(parent,key,value,depth){if(value!==null&&typeof value==='object'){let d=document.createElement('details');d.open=depth<1;let s=document.createElement('summary');s.textContent=key+(Array.isArray(value)?` (${value.length})`:'');d.append(s);let container=document.createElement('div');container.className='tree';d.append(container);parent.append(d);let populated=false;function populate(){if(populated)return;populated=true;let entries=Object.entries(value);for(let [k,v] of entries)add(container,Array.isArray(value)?`#${+k+1}`:k,v,depth+1);if(!entries.length){let e=document.createElement('span');e.className='muted';e.textContent='—';container.append(e)}}d.addEventListener('toggle',()=>{if(d.open)populate()});if(d.open)populate()}else{let row=document.createElement('div');row.className='kv';let k=document.createElement('div');k.className='key';k.textContent=key;let v=document.createElement('div');v.className='value';v.textContent=display(value);row.append(k,v);parent.append(row)}}if(obj&&typeof obj==='object')for(let [k,v] of Object.entries(obj))add(root,k,v,0);else root.textContent=display(obj);return root}
function openDetail(title,content){
  const dialog=$('detailDialog');
  dialog.setAttribute('aria-labelledby','detailTitle');
  $('closeDetail').setAttribute('aria-label','Close details');
  $('detailTitle').textContent=title;
  $('detailContent').replaceChildren(content);
  dialog.showModal();
  dialog.scrollTop=0;
}
function detail(title,obj){openDetail(title,tree(obj))}
function renderGraphNodeDetail(node,rawNodes,nodesByGuid){
  const content=document.createElement('div');
  content.className='graph-node-detail';
  const cell=value=>`<td>${esc(display(value))}</td>`;
  const threats=rawNodes.filter(item=>item.asset_guid===node.guid).map(item=>
    `<tr>${cell(item.threat_id)}${cell(item.threat_name)}<td>${phase(item.phase)}</td>${cell(item.tactic)}</tr>`
  );
  const flows=graphEdges.filter(edge=>edge.source_guid===node.guid||edge.target_guid===node.guid).map(edge=>
    `<tr>${cell(edge.label)}${cell(nodesByGuid.get(edge.source_guid)?.name)}${cell(nodesByGuid.get(edge.target_guid)?.name)}</tr>`
  );
  content.innerHTML=`
    ${node.phases.length?`<div class="graph-node-phases"><strong>UKC Phase</strong>${node.phases.map(phase).join('')}</div>`:''}
    <section>
      <h3>Threats (${threats.length})</h3>
      ${threats.length?table(['Threat ID','Threat Name','Phase','Tactic'],threats):'<p class="muted small">No mapped threats.</p>'}
    </section>
    <section>
      <h3>Data Flows (${flows.length})</h3>
      ${flows.length?table(['Data Flow','Source','Destination'],flows):'<p class="muted small">No connected data flows.</p>'}
    </section>`;
  openDetail(node.name,content);
}
// [2.61 report/UI] Omit presentation-only cycle labels; preserve original path JSON.
function cleanPathSummary(v){return String(v??'').replace(/\[Cycle\s+\d+:\s*/gi,'').replace(/\](?=\s*(?:=>|$))/g,'')}
function pathCycles(p){return (p.cycles||[]).map((c,i)=>{
 const nodes=['entry','in','through','out'].flatMap(k=>(c[k]||[]).map(n=>({n,k})));
 return `<section class="cycle"><div class="steps" style="--step-count:${Math.min(5,Math.max(1,nodes.length))}">${nodes.map(({n,k},j)=>`<div class="path-step-group">${j?'<span class="arrow" aria-hidden="true">→</span>':''}<div class="step">${phase(n.ukc_phase||k)}<strong>${esc(n.asset||n.asset_name)}</strong><small>${esc([n.threat_id,n.threat_name].filter(Boolean).join(' '))}</small><small>${esc(n.tactic)}</small></div></div>`).join('')}</div></section>`
 }).join('')}
$('closeDetail').onclick=()=>$('detailDialog').close();$('detailDialog').onclick=e=>{if(e.target===$('detailDialog'))$('detailDialog').close()};
qsa('[data-ai]').forEach(b=>b.onclick=()=>{state.aiTab=b.dataset.ai;renderAI()});
const fieldTitles={rule_based_feasibility:'Feasibility',rule_based_asset_impact_score:'Asset Impact Score',rule_based_impact_rating:'Impact Rating',overall_summary:'Overall Assessment Summary',summary_narrative:'Functional-Level Analysis Summary',narrative:'Attack Path Narrative',cve_refs:'CVE References',cwe_refs:'CWE References',phase_validity:'UKC Phase Validity',attack_tree:'Attack Tree',cybersecurity_goal:'CS Goal',source_vehicle_path_ids:'Source Vehicle Path IDs'};
function aiTitle(k){return fieldTitles[k]||String(k).replace(/_/g,' ').replace(/\b\w/g,c=>c.toUpperCase()).replace(/\b(Cve|Cwe|Ukc|Id|Ids|Cvss|Ics)\b/g,x=>x.toUpperCase())}
// Display existing AI fields in a compact, responsive reading layout.
// [2.61 report/UI] Hide empty optional fields recursively; preserve 0 and false.
// Provenance and confidence remain in saved JSON; use non-repetitive UI labels.
const aiVisibleKey=k=>!/(^|_)confidence($|_)/i.test(k)&&!['overall_validity','analysis_methodology','phase_validity','ukc_phase_validity','data_quality_assessment','rule_based_ukc_phases','rule_based_impact','risk_scope','risk_source','entry_point_assessment','attack_objective','cross_scenario_insights','priority_mitigation_plan','lifecycle_considerations','novel_attack_surfaces_summary','cross_scenario_insights_ko','priority_mitigation_ko','feasibility_scores','overall_feasibility_score','risk_score'].includes(k);
const aiPresent=v=>v!==null&&v!==undefined&&(typeof v==='string'?v.trim()!==''&&!['—','-','...','n/a','null','none','unspecified','unknown','not specified','not provided'].includes(v.trim().toLowerCase()):Array.isArray(v)?v.some(aiPresent):typeof v==='object'?Object.entries(v).some(([k,x])=>aiVisibleKey(k)&&aiPresent(x)):true);
const cleanInference=v=>typeof v==='string'?v.replace(/\[INFERRED\]\s*/gi,''):v;
const aiScalar=v=>v===null||typeof v!=='object';
const aiSize=v=>typeof v==='string'?v.length:JSON.stringify(v??'').length;
const aiTone=(k,v)=>{if(typeof v==='boolean')return /novel_finding/.test(k)?'':v?'positive':'negative';const a=String(v??'').toLowerCase().trim();if(/risk|impact|severity/.test(k)&&['critical','severe','high','major'].includes(a))return 'negative';if(/risk|impact|severity/.test(k)&&['medium','moderate'].includes(a))return 'warning';if(/risk|impact|severity/.test(k)&&['low','negligible','minor'].includes(a))return 'positive';if(/confidence|validity|plausibility/.test(k)&&['high','valid','true'].includes(a))return 'positive';if(/confidence|validity|plausibility/.test(k)&&['invalid','low','false'].includes(a))return 'negative';return ''};
function aiValue(value,key=''){
 if(!aiPresent(value))return '';
 if(typeof value==='boolean')return `<span class="ai-status ${aiTone(key,value)}">${value?'True':'False'}</span>`;
 if(Array.isArray(value)){
  value=value.filter(aiPresent);
  if(value.every(v=>typeof v==='string'&&v.length<=100)&&/ids?$|assets$|tactics$|goals$|references$/.test(key))return `<span class="ai-inline-list">${value.map(esc).join(', ')}</span>`;
  if(value.every(v=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.values(v).every(aiScalar))){
   const keys=[...new Set(value.flatMap(v=>Object.keys(v)))].filter(k=>aiVisibleKey(k)&&value.some(v=>aiPresent(v[k])));
   if(keys.length&&keys.length<=5&&value.every(v=>Object.keys(v).every(k=>aiSize(v[k])<500)))return `<div class="ai-data-table"><table><thead><tr>${keys.map(k=>`<th>${esc(aiTitle(k))}</th>`).join('')}</tr></thead><tbody>${value.map(v=>`<tr>${keys.map(k=>`<td>${aiValue(v[k],k)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }
  return '<ol class="ai-list">'+value.map(v=>'<li>'+aiValue(v,key)+'</li>').join('')+'</ol>';
 }
 if(typeof value==='object')return '<dl class="ai-object">'+Object.entries(value).filter(([k,v])=>aiVisibleKey(k)&&aiPresent(v)).map(([k,v])=>`<div class="ai-pair"><dt>${esc(aiTitle(k))}</dt><dd>${aiValue(v,k)}</dd></div>`).join('')+'</dl>';
 const tone=aiTone(key,value);return `<span class="${tone?'ai-status '+tone:'ai-text'}">${esc(cleanInference(value))}</span>`;
}
function aiBlocks(obj,skip=[]){
 const fields=Object.entries(obj||{}).filter(([k,v])=>!skip.includes(k)&&aiVisibleKey(k)&&aiPresent(v));
 const short=([k,v])=>k==='priority_threat_ids'||(aiScalar(v)&&aiSize(v)<=110&&!/narrative|summary|assessment|description|objective|sequence|methodology/.test(k))||(Array.isArray(v)&&v.every(x=>typeof x==='string'&&x.length<=80)&&aiSize(v)<=180&&/ids?$|assets$|tactics$|goals$|references$/.test(k));
 const facts=fields.filter(short),sections=fields.filter(x=>!short(x));
 const pairGroups=[['recommendations','required_equipment']];
 const fullWidth=([k,v])=>/^(phase_sequence|narrative(?:_en|_ko)?|attack_path_narrative|common_attack_patterns|systemic_weaknesses|damage_scenario|functional_impact|attack_tree|component_details_used|cybersecurity_requirements|recommended_mitigations)$/.test(k)||(!aiScalar(v)&&!Array.isArray(v))||aiSize(v)>850;
 const used=new Set(),blocks=[];
 const section=([k,v],wide=false)=>`<section class="ai-section${wide?' ai-wide':''}"><h3>${esc(aiTitle(k))}</h3>${aiValue(v,k)}</section>`;
 for(const field of sections){const [k]=field;if(used.has(k))continue;const pair=pairGroups.find(g=>g[0]===k&&sections.some(([n])=>n===g[1])&&!used.has(g[1]));if(pair){const other=sections.find(([n])=>n===pair[1]);blocks.push(`<div class="ai-paired">${section(field)}${section(other)}</div>`);used.add(pair[1]);}else blocks.push(section(field,fullWidth(field)));used.add(k);}
 return (facts.length?`<dl class="ai-facts">${facts.map(([k,v])=>`<div${k==='priority_threat_ids'?' class="ai-priority-threats"':''}><dt>${esc(aiTitle(k))}</dt><dd>${aiValue(v,k)}</dd></div>`).join('')}</dl>`:'')+blocks.join('');
}
function renderAI(){qsa('[data-ai]').forEach(b=>b.classList.toggle('active',b.dataset.ai===state.aiTab));const root=$('aiBody');root.innerHTML='';let ai={...(state.data?.ai||{})},key=Object.keys(ai).find(k=>k.endsWith('_level_review'));if(key&&ai[key]&&typeof ai[key]==='object'){ai[key]={...ai[key]};delete ai[key].highest_risk_path_id;}let system=state.aiTab==='system',content=state.aiTab==='all'?ai:system?ai[key]:ai.functional_level_analysis;if(!content||!Object.keys(content).length){root.innerHTML='<div class="empty">No AI analysis result available.</div>';return}if(state.aiTab==='all'){root.append(tree(content));return}
const rowsKey=system?'path_reviews':'functional_scenarios',rows=Array.isArray(content[rowsKey])?content[rowsKey]:[],summaryKey=system?'overall_summary':'summary_narrative',summary=content[summaryKey]||content[summaryKey+'_en']||content[summaryKey+'_ko'],idKey=system?'path_id':'scenario_id',summaryFields=system?[]:['target_asset'];const extras=Object.fromEntries(Object.entries(content).filter(([k])=>![rowsKey,'analysis_methodology',...summaryFields].includes(k)&&!( [summaryKey,summaryKey+'_en',summaryKey+'_ko'].includes(k)&&content[k]===summary)));const cell=x=>`<td>${esc(display(x))}</td>`,rated=(x,k)=>`<td>${aiValue(x,k)}</td>`,risk=state.data?.functional_risk_levels||[];const narrative=x=>x.narrative||x.narrative_en||x.narrative_ko||'';const ruleRisk=state.data?.rule_path_risk_summary;const ruleRiskNote=system&&ruleRisk?`<div class="ai-summary"><strong>Existing rule-based path risk scores:</strong> ${esc(ruleRisk.minimum)}–${esc(ruleRisk.maximum)} (${esc(ruleRisk.count)} / ${esc(ruleRisk.total_paths)} paths).</div>`:'';const fallbackNote=x=>x.llm_asset_risk_estimate?.level?`<div class="muted small">Asset estimate: ${esc(x.llm_asset_risk_estimate.level)} (unverified)</div>`:'';
root.innerHTML=`<div class="ai-overview"><div class="card-head"><h2>${system?'Overall Assessment Summary':'Functional-Level Analysis Summary'}</h2>${link(state.data.files?.ai,'Save JSON',true)}</div>${summaryFields.length?'<div class="ai-meta">':''}${summaryFields.filter(k=>aiPresent(content[k])&&content[k]!=='Not assessed').map(k=>`<div><small>${esc(aiTitle(k))}</small><strong>${aiValue(content[k],k)}</strong></div>`).join('')}${summaryFields.length?'</div>':''}${ruleRiskNote}${summary?`<div class="ai-summary">${aiValue(summary)}</div>`:''}<div class="ai-extra">${aiBlocks(extras)}</div></div><div class="ai-records"><div class="card-head"><h2>${system?'Path Reviews':'Functional-Level Scenarios'} <small class="muted">(${rows.length})</small></h2><input class="search" id="aiSearch" placeholder="${system?'Search path reviews':'Search scenarios'}"></div><div id="aiRows"></div></div><div id="aiDetail" class="ai-detail"></div>`;
let selected=state.aiSelected?.[state.aiTab]??0;function select(i){selected=i;(state.aiSelected??={})[state.aiTab]=i;const item=rows[i],d=$('aiDetail');qsa('[data-ai-row]',root).forEach(r=>{r.classList.toggle('selected-row',+r.dataset.aiRow===i);r.setAttribute('aria-selected',String(+r.dataset.aiRow===i))});if(!item){d.innerHTML='';return}const title=system?item.path_id:[item.scenario_id,item.affected_function_name].filter(Boolean).join(' — ');d.innerHTML=`<div class="card-head"><h2>${esc(title||'Details')}</h2>${!system&&(risk[i]??item.risk_level)?`<div class="ai-heading-risk">Risk Level: ${aiValue(risk[i]??item.risk_level,'risk_level')}</div>`:''}</div><div class="ai-detail-grid">${aiBlocks(item,[idKey,'llm_asset_risk_estimate',...(!system&&risk[i]===item.risk_level?['risk_level']:[])])}</div>`}
function draw(){const q=$('aiSearch').value,items=rows.map((item,i)=>({item,i})).filter(({item})=>contains(item,q));$('aiRows').innerHTML=system?table(['Path ID','Risk (asset/mode)','Narrative Summary'],items.map(({item:x,i})=>`<tr tabindex="0" data-ai-row="${i}">${cell(x.path_id)}${`<td>${aiValue(x.risk_level??'Not assessed','risk_level')}${fallbackNote(x)}</td>`}<td class="ai-narrative-cell">${esc(cleanInference(narrative(x)))}</td></tr>`)):table(['ID','Function Name','CS Goal','Safety','Financial','Operational','Privacy','Risk (asset/mode)'],items.map(({item:x,i})=>`<tr tabindex="0" data-ai-row="${i}">${cell(x.scenario_id)}<td>${esc(display(x.affected_function_name))}${x.is_novel_finding?'<span class="novel-mark">Novel finding</span>':''}</td>${cell(x.cybersecurity_goal)}${rated(x.safety_impact,'safety_impact')}${rated(x.financial_impact,'financial_impact')}${rated(x.operational_impact,'operational_impact')}${rated(x.privacy_impact,'privacy_impact')}<td>${aiValue(risk[i]??x.risk_level,'risk_level')}${fallbackNote(x)}</td></tr>`));qsa('[data-ai-row]',root).forEach(r=>{r.onclick=()=>select(+r.dataset.aiRow);r.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select(+r.dataset.aiRow)}}});select(items.some(x=>x.i===selected)?selected:items[0]?.i??-1)}$('aiSearch').oninput=draw;if(state.aiRestoreQuery){$('aiSearch').value=state.aiRestoreQuery;state.aiRestoreQuery=''}draw()}
$('libraryTabs').innerHTML=Object.entries(libs).map(([k,v])=>`<button data-library="${k}">${esc(v)}</button>`).join('')+'<button data-library="hierarchy">Asset Hierarchy</button>';qsa('[data-library]').forEach(b=>b.onclick=()=>loadLibrary(b.dataset.library));async function loadLibrary(k){state.library=k;qsa('[data-library]').forEach(b=>b.classList.toggle('active',b.dataset.library===k));const r=$('libraryBody');r.innerHTML='<div class="empty">Loading…</div>';try{let d=await api(k==='hierarchy'?'/api/hierarchy/'+state.domain:'/api/library/'+state.domain+'/'+k);r.innerHTML=`<div class="card-head"><h2>${esc(libs[k]||'Asset Hierarchy')} · ${esc(labels[state.domain])}</h2></div>`;r.append(tree(d))}catch(e){r.textContent=e.message}}
renderLibSettings();
clearDFD();

const WORKSPACE_KEY='threatcraft.workspace.v25';
let restoringWorkspace=false, librarySlot=null;
function readWorkspace(){try{return JSON.parse(sessionStorage.getItem(WORKSPACE_KEY)||'null')}catch{return null}}
function saveWorkspace(){if(restoringWorkspace)return;try{const cfg={};for(const id of ['target','boundary','mode','depth','max_paths','provider','model','outputFolder'])cfg[id]=$(id).value;sessionStorage.setItem(WORKSPACE_KEY,JSON.stringify({domain:state.domain,chosen:state.chosen,current:state.current,jobId:state.job?.id||null,fileName:$('fileName').textContent,cfg,selection:state.selection,tab:state.tab,query:state.query,resultPage:state.page,selectedResult:state.selectedResult,detailTab:state.detailTab,aiSelected:state.aiSelected,aiQuery:$('aiSearch')?.value||'',mapQuery:$('mapSearch').value,dfdLayout:dfdView.model,graphScale,graphMode,librarySlot,scrollY:window.scrollY,settingsScroll:$('settingsScroll').scrollTop}))}catch(e){console.warn('Workspace could not be saved',e)}}
function libraryDB(){return new Promise((resolve,reject)=>{const r=indexedDB.open('ThreatCraftWorkspace',1);r.onupgradeneeded=()=>r.result.createObjectStore('libraries');r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function saveLibraryFile(input){if(!librarySlot)librarySlot=crypto.randomUUID();const slot=librarySlot;saveWorkspace();try{const db=await libraryDB();const tx=db.transaction('libraries','readwrite'),store=tx.objectStore('libraries'),k=slot+':'+input.dataset.lib;input.files[0]?store.put(input.files[0],k):store.delete(k);tx.oncomplete=()=>db.close();tx.onerror=()=>db.close()}catch(e){console.warn('Library selection could not be saved',e)}}
async function restoreLibraryFiles(){if(!librarySlot)return;try{const db=await libraryDB();const store=db.transaction('libraries','readonly').objectStore('libraries');const inputs=qsa('[data-lib]');await Promise.all(inputs.map(input=>new Promise(resolve=>{const r=store.get(librarySlot+':'+input.dataset.lib);r.onsuccess=()=>{if(r.result){const dt=new DataTransfer();dt.items.add(r.result);input.files=dt.files;const row=input.closest('.library-row'),name=qs('.file-value',row);name.textContent=r.result.name;name.title=r.result.name;row.classList.add('custom-file')}resolve()};r.onerror=resolve})));db.close()}catch(e){console.warn('Library selections could not be restored',e)}}
function clearLibraryFiles(){const slot=librarySlot;librarySlot=null;if(!slot)return;libraryDB().then(db=>{const tx=db.transaction('libraries','readwrite');for(const k of Object.keys(libs))tx.objectStore('libraries').delete(slot+':'+k);tx.oncomplete=()=>db.close();tx.onerror=()=>db.close()}).catch(()=>{})}
async function restoreWorkspace(){const saved=readWorkspace();if(!saved||!labels[saved.domain]){page('domain');return}restoringWorkspace=true;try{state.domain=saved.domain;chooseDomain(labels[saved.chosen]?saved.chosen:saved.domain);$('domainLabel').textContent=labels[state.domain];$('systemLabel').textContent=systemLabels[state.domain];renderLibSettings();const cfg=saved.cfg||{};if(cfg.provider){$('provider').value=cfg.provider;$('provider').onchange()}for(const [k,v] of Object.entries(cfg))if(k!=='key'&&$(k))$(k).value=v;librarySlot=saved.librarySlot||null;await restoreLibraryFiles();if(saved.current==='domain'){page('domain');return}page('setup');if(!saved.jobId)return;try{state.job=await api('/api/job/'+encodeURIComponent(saved.jobId))}catch(e){try{state.job=await api('/api/load-result',{id:saved.jobId,domain:state.domain})}catch(_){state.job=null;notify('The previous analysis session is no longer available. Select the TM7 file or Load Results.',true);return}}state.selection=saved.selection||{};setFileName(saved.fileName||'TM7 File');$('run').disabled=state.job.status!=='ready'&&state.job.status!=='error';if(state.job.dfd){initDFD();if(saved.dfdLayout?.nodes?.length===state.job.dfd.nodes.length&&saved.dfdLayout?.boundaries?.length===state.job.dfd.boundaries.length){dfdView.model=dfdCopy(saved.dfdLayout);renderDFD();fitDFD('fit')}}updateProgress(state.job);if(['complete','partial'].includes(state.job.status)){await loadResults();state.tab=['assets','paths','system','functional','report'].includes(saved.tab)?saved.tab:'assets';state.query=saved.query||'';state.page=Math.max(0,Number(saved.resultPage)||0);state.selectedResult=saved.selectedResult??null;state.detailTab=saved.detailTab||'cwe';state.aiSelected=saved.aiSelected||{};state.aiRestoreQuery=saved.aiQuery||'';graphScale=Math.max(.25,Math.min(8,Number(saved.graphScale)||1));graphMode=['width','all','compact'].includes(saved.graphMode)?saved.graphMode:'compact';page(saved.current==='setup'?'setup':'results');renderResult()}else if(state.job.status==='mapping'){state.hierarchy=await api('/api/hierarchy/'+state.domain);for(const el of state.job.elements)if(!state.selection[el.asset_guid])state.selection[el.asset_guid]=[emptyEntry()];state.available.add('mapping');$('mapSearch').value=saved.mapQuery||'';renderMapping();page('mapping')}else if(state.job.status==='running'){state.busy=true;renderActions();if(saved.current==='mapping'&&state.job.elements?.length){state.hierarchy=await api('/api/hierarchy/'+state.domain);state.available.add('mapping');for(const el of state.job.elements)if(!state.selection[el.asset_guid])state.selection[el.asset_guid]=[emptyEntry()];renderMapping();$('finalize').disabled=true;page('mapping')}poll()}requestAnimationFrame(()=>{$('settingsScroll').scrollTop=saved.settingsScroll||0;window.scrollTo(0,saved.scrollY||0)})}catch(e){notify('Could not restore workspace: '+e.message,true);page('setup')}finally{restoringWorkspace=false;saveWorkspace()}}

// Background preference is separate from the analysis session and never stores credentials.
const THEME_KEY='threatcraft.background';
function setWorkspaceTheme(value){const theme=value==='light'?'light':'dark';document.documentElement.dataset.workspaceTheme=theme;$('themeLight').setAttribute('aria-pressed',String(theme==='light'));$('themeDark').setAttribute('aria-pressed',String(theme==='dark'));try{localStorage.setItem(THEME_KEY,theme)}catch{}const report=state.data?.files?.report;if(report){for(const id of ['reportFrame','resultReportFrame']){const f=$(id);if(f.getAttribute('src')){const next=reportPreview(report);if(f.getAttribute('src')!==next)f.src=next;}}}}
let initialTheme='dark';try{initialTheme=localStorage.getItem(THEME_KEY)||'dark'}catch{}setWorkspaceTheme(initialTheme);
$('themeLight').onclick=()=>setWorkspaceTheme('light');$('themeDark').onclick=()=>setWorkspaceTheme('dark');
window.addEventListener('pagehide',saveWorkspace);window.addEventListener('beforeunload',saveWorkspace);restoreWorkspace();
