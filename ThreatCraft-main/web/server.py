"""Local browser interface for the existing ThreatCraft engines."""
from __future__ import annotations
import base64, dataclasses, importlib, json, mimetypes, os, re, subprocess, sys, threading, time, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse, unquote, parse_qs
from functools import lru_cache

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / 'web'
RUNS = ROOT / 'web_output'
DOMAINS = ('automotive', 'ics', 'enterprise')
LIBS = {'asset':'asset_to_threats', 'threat':'threat_to_tactic', 'av':'attack_vector_feasibility', 'dep':'dependency', 'impact':'impact_map'}
JOBS = {}
LOCK = threading.Lock()

def read(p): return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def write(p, x): Path(p).write_text(json.dumps(x, ensure_ascii=False, indent=2), encoding='utf-8')
def domain(x):
    if x not in DOMAINS: raise ValueError('Invalid domain')
    return x
@lru_cache(None)
def modules(d):
    domain(d)
    sys.path.insert(0, str(ROOT/'code'/'frontend'/d))
    sys.path.insert(0, str(ROOT/'code'/'backend'))
    return (importlib.import_module('tool_attack_paths_'+d), importlib.import_module('tool_threat_mapper_'+d), importlib.import_module('parse_attack_graph_'+d))

def default_lib(d,k): return ROOT/'code'/'backend'/'threat_library'/d/f'{LIBS[k]}_{d}.json'
def decode(s): return base64.b64decode(s, validate=True)
def safe_name(s): return re.sub(r'[^\w. -]', '_', Path(str(s).replace('\\','/')).name) or 'input'
def val(x): return SimpleNamespace(get=lambda: str(x or ''))
def new_job(d):
    key=uuid.uuid4().hex; p=RUNS/key; p.mkdir(parents=True)
    job={'id':key,'domain':d,'dir':p,'status':'ready','progress':0,'message':'Ready','logs':[],'files':{},'elements':[],'dfd':None,'analysis_clock':(0.0,None)}
    JOBS[key]=job; return job

def log(j,s): j['logs'].append(str(s))
def progress(j,s,p): j.update(message=s,progress=p); log(j,s)
def parse_input(j):
    _,_,b=modules(j['domain']); nodes,flows,bounds=b.parse_tm7(j['tm7'])
    j['dfd']={'nodes':[dataclasses.asdict(n) for n in nodes.values()], 'flows':[dataclasses.asdict(f) for f in flows], 'boundaries':bounds}
    return j['dfd']
def files(j): return {k:f'/output/{j["id"]}/{v.name}' for k,v in j['files'].items() if v.exists()}
def elapsed_seconds(j):
    accumulated, started = j.get('analysis_clock', (0.0, None))
    return max(0.0, accumulated + (time.monotonic() - started if started is not None else 0.0))
def stop_analysis_clock(j):
    j['analysis_clock'] = (elapsed_seconds(j), None)
def public(j):
    return {k:j.get(k) for k in ('id','domain','status','progress','message','logs','elements','dfd','error')} | {'elapsed_seconds':int(elapsed_seconds(j)), 'files':files(j),'output_folder':str(j['dir'].relative_to(ROOT))+'/' if j['dir'].is_relative_to(ROOT) else str(j['dir'])}
def task(j,fn,*args):
    def worker():
        try:
            with LOCK: fn(j,*args)
        except Exception as e:
            stop_analysis_clock(j);j.update(status='error',message=str(e),error=str(e));log(j,'[ERROR] '+str(e))
        finally:
            if 'cfg' in j: j['cfg'].pop('key',None) if j['status'] in ('complete','error') else None
    accumulated = elapsed_seconds(j) if j['status']=='mapping' else 0.0
    j['analysis_clock']=(accumulated,time.monotonic())
    j.update(status='running',error=None); threading.Thread(target=worker,daemon=True).start()

def rule(j,cfg):
    d=j['domain']; p=j['dir']; a,m,b=modules(d); j['cfg']=cfg
    requested=str(cfg.get('output_folder','')).strip()
    if requested:
        dest=Path(requested).expanduser()
        if not dest.is_absolute(): dest=ROOT/dest
        dest=dest.resolve()
        if dest!=p.resolve():
            import shutil
            dest=dest/j['id'] if dest.name!=j['id'] else dest
            if dest.exists(): raise ValueError('Output folder already exists. Choose another folder.')
            dest.parent.mkdir(parents=True,exist_ok=True)
            old=p; shutil.move(str(old),str(dest)); p=dest; j['dir']=p
            if j['tm7'].parent==old: j['tm7']=p/j['tm7'].name
    libs={k:default_lib(d,k) for k in LIBS}
    for k,v in cfg.get('libraries',{}).items():
        if k not in LIBS: continue
        fp=p/f'{k}_custom.json'; fp.write_bytes(decode(v['data'])); read(fp); libs[k]=fp
    j['libs']=libs
    target=str(cfg.get('target','')).strip(); boundary=str(cfg.get('boundary','')).strip(); mode=cfg.get('mode','remote')
    if not target or mode not in ('remote','adjacent','local','physical'): raise ValueError('Target Asset and Attack Mode are required.')
    if not boundary: raise ValueError('Trust Boundary is required.')
    for key,default in [('depth',30),('cycles',4),('max_paths',2000)]:
        cfg[key]=int(cfg.get(key,default));
        if cfg[key]<1: raise ValueError('Analysis options must be positive.')
    out=p/'_ag_tmp_web.json'; report=p/'attack_report.html'; graph=p/'attack_graph'
    cmd=[sys.executable,str(ROOT/'code'/'backend'/f'parse_attack_graph_{d}.py'),'--tm7',str(j['tm7']),'--type',mode,'--target',target,'--boundary',boundary,'--max-depth',str(cfg['depth']),'--out',str(out),'--render-merged-graph','--merged-graph-out',str(graph),'--merged-graph-format','png','--no-render-attack-tree','--detection-report',str(report)]
    for k,flag in [('asset','asset-map'),('threat','threat-map'),('av','attack-vector-map'),('dep','dependency-map'),('impact','impact-map')]: cmd += ['--'+flag,str(libs[k])]
    progress(j,'Running rule-based analysis…',10)
    r=subprocess.run(cmd,cwd=str(ROOT/'code'/'backend'),capture_output=True,text=True,encoding='utf-8',errors='replace')
    log(j,r.stdout);log(j,r.stderr)
    if r.returncode or not out.exists(): raise RuntimeError('Backend execution failed. Check the analysis log.')
    result=read(out); j['result']=result
    if not result.get('ok'): raise RuntimeError(str(result.get('reason','Analysis returned no result.')))
    j['files'].update(raw=out,report=report,graph=graph.with_suffix('.png'),pdf=report.with_suffix('.pdf'))
    j['elements']=m.extract_elements(result)
    asset_data=read(libs['asset'])
    for el in j['elements']:
        if hasattr(m,'_get_dfd_threats'):
            el['dfd_threats']=[str(t.get('id') or t.get('tid') or '') for t in m._get_dfd_threats(el['name'],asset_data) if t.get('id') or t.get('tid')]
    progress(j,'Configure implementation details of assets',40);stop_analysis_clock(j);j['status']='mapping'

def make_mapping(j, selections):
    a,m,b=modules(j['domain']); data=read(j['libs']['asset']); result=j['result']
    context=m._build_flow_context(result,data) if hasattr(m,'_build_flow_context') else {}
    deps=m._load_dep_rules(str(j['libs']['dep'])) if hasattr(m,'_load_dep_rules') else {}
    mapping=[]
    for el in j['elements']:
        entries=[]
        for item in selections.get(el['asset_guid'],[]):
            e=SimpleNamespace(v_cat=val(item.get('category')),v_type=val(item.get('asset_type')),v_kind=val(item.get('asset_kind')),v_detail=val(item.get('asset_kind_detail')), _selected_props=item.get('asset_properties',[]))
            e.is_filled=lambda e=e:m._CategoryEntry.is_filled(e)
            e.to_dict=lambda e=e:m._CategoryEntry.to_dict(e)
            entries.append(e)
        row=SimpleNamespace(el=el,entries=entries,at_data=data,predecessor_ids=context.get(el['asset_guid'],{}).get('predecessor_ids',[]),dep_rules=deps)
        mapping.append(m._MapRow.to_dict(row))
    return mapping

class WebAnalysis:
    def __init__(self,j,a):
        self.j=j; self.a=a; cfg=j['cfg']; self.backend_path=ROOT/'code'/'backend'/f'parse_attack_graph_{j["domain"]}.py'
        self._report_html_path=str(j['files']['report']);self._raw_result_for_gemini=j['result']
        self._mapping_cache=j['mapping'];self._paths_cache=j['paths']
        for k,v in {'ai_provider':cfg.get('provider','gemini'),'llm_api_key':cfg.get('key',''),'ai_model':cfg.get('model',''),'tm7':j['tm7'],'mode':cfg['mode'],'target':cfg['target'],'boundary':cfg.get('boundary',''),'depth':cfg['depth'],'out_dir':j['dir'],'additional_info':cfg.get('additional_info','')}.items(): setattr(self,'v_'+k,val(v))
        for k,p in j['libs'].items(): setattr(self,'v_'+k,val(p))
    def after(self,ms,callback): callback()
    def _log(self,s): log(self.j,s)
    def _set_progress(self,s,p=-1): progress(self.j,s,p if p>=0 else self.j['progress'])
    def _notify_error(self,title,msg): log(self.j,'[ERROR] '+title+': '+msg)
    def _notify_warning(self,title,msg): log(self.j,'[WARN] '+title+': '+msg)
    def __getattr__(self,n):
        try: descriptor=self.a.AIAnalysis.__dict__[n]
        except KeyError: raise AttributeError(n) from None
        return descriptor.__get__(self,type(self))

def finalize(j,selections):
    a,m,b=modules(j['domain']); cfg=j['cfg']; p=j['dir']; result=j['result']
    progress(j,'Enumerating paths…',45)
    mapping=make_mapping(j,selections); j['mapping']=mapping
    a._build_tactic_map(read(j['libs']['threat']).get('UnifiedKillChain',{}))
    ni={n['node_id']:a.PathNode(n) for n in result.get('nodes',[]) if n.get('node_id')}
    raw=result.get('paths',[]); paths=a.enumerate_multi_cycle_paths(raw,ni,max_cycles=cfg['cycles'],max_single=cfg['max_paths']//4,max_multi=cfg['max_paths']-cfg['max_paths']//4);j['paths']=paths
    meta={'project':cfg.get('project',''),'tm7':str(j['tm7']),'mode':cfg['mode'],'target':cfg['target'],'boundary':cfg.get('boundary',''),'raw_path_count':len(raw)}
    full=a.build_full_json(mapping,paths,meta); j['full']=full
    jp=p/'attack_paths.json'; cp=p/'attack_paths.csv'; write(jp,full);cp.write_text(a.build_full_csv(mapping,paths),encoding='utf-8-sig');j['files'].update(json=jp,csv=cp)
    by_name={m['name']:m for m in mapping}; enrich=dict(result); enrich['nodes']=[]
    for n in result.get('nodes',[]):
        n=dict(n); mm=by_name.get(n.get('asset_name'),{})
        for k in ('category','asset_type','asset_kind','asset_properties','cwes','cwe_count','threats','threat_count','source'):
            if k in mm: n[k]=mm[k] or n.get(k) if k in ('category','asset_type','asset_kind') else mm[k]
        enrich['nodes'].append(n)
    if cfg.get('key') or cfg.get('provider')=='ollama':
        progress(j,'Running AI Analysis…',50)
        h=WebAnalysis(j,a)
        try:
            ai=h._run_ai_with_mapping(enrich,p)
            if ai and Path(ai).exists():
                j['files']['ai']=Path(ai); j['ai']=read(ai)
            if h._report_html_path and Path(h._report_html_path).exists():
                j['files']['report']=Path(h._report_html_path)
                # Legacy report fallback may write outside this run: copy back into its own folder.
                if j['files']['report'].parent!=p:
                    import shutil
                    dest=p/'attack_report.html'; shutil.copyfile(j['files']['report'],dest);j['files']['report']=dest
        except Exception as e: log(j,'[ERROR] AI analysis: '+str(e))
    report=j['files']['report']; pdf=report.with_suffix('.pdf')
    if report.exists() and (not pdf.exists() or report.stat().st_mtime>pdf.stat().st_mtime):
        progress(j,'Generating final report…',95)
        try: b._convert_html_to_pdf(report,pdf)
        except Exception as e: log(j,'[WARN] PDF: '+str(e))
    if pdf.exists(): j['files']['pdf']=pdf
    progress(j,'Done',100);stop_analysis_clock(j);j['status']='complete'

def api_test(cfg):
    provider=cfg.get('provider'); model=cfg.get('model'); key=cfg.get('key','')
    if provider=='gemini':
        from google import genai
        from google.genai import types
        if not key: raise ValueError('Enter an API key.')
        r=genai.Client(api_key=key).models.generate_content(model=model,contents='Reply with exactly: OK',config=types.GenerateContentConfig(max_output_tokens=10));return r.text
    from openai import OpenAI
    if provider=='ollama':
        url=key or os.getenv('OLLAMA_BASE_URL','http://localhost:11434/v1/');url=url.rstrip('/');url=url if url.endswith('/v1') else url+'/v1';c=OpenAI(base_url=url,api_key='ollama',timeout=25)
    else:
        if not key: raise ValueError('Enter an API key.')
        c=OpenAI(api_key=key,timeout=25)
    return c.chat.completions.create(model=model,messages=[{'role':'user','content':'Reply with exactly: OK'}],max_tokens=10).choices[0].message.content

# Responsive screen-only styles for the embedded report. The original HTML/PDF stay unchanged.
EMBEDDED_REPORT_STYLE = """<style id="threatcraft-embedded-layout">
@media screen {
 html,body{width:100%;margin:0;box-sizing:border-box;overflow-x:hidden;background:#dce3ec;color:#20344c;font-family:Arial,sans-serif;font-size:16px;line-height:1.55}
 *,*::before,*::after{box-sizing:border-box}
 .container{width:100%;max-width:none!important;margin:0!important;padding:clamp(14px,2.1vw,28px)!important;min-width:0}
 .section,.ai-section,.card,.metric,.diagram-section,.figure-wrap,.diagram-layout,.side-panel,.dfd-area{min-width:0;max-width:100%;overflow-wrap:anywhere}
 .section{margin-top:24px}.card,.metric,.diagram-section{background:#e7ecf3;border-color:#bdc9db}
 h1{font-size:clamp(24px,2.4vw,32px);line-height:1.25}h2{font-size:23px;line-height:1.35}h3{font-size:19px}
 p,li{font-size:16px;line-height:1.6}.note,.small{font-size:14px;line-height:1.5}
 .grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,200px),1fr));gap:10px}.metric b{font-size:14px}
 table{width:100%;max-width:100%;table-layout:fixed;font-size:15px}th,td{font-size:15px;white-space:normal!important;overflow-wrap:anywhere;word-break:normal;padding:9px 10px;vertical-align:top}th{background:#cbd7e5}
 img,svg,video{max-width:100%;height:auto}.graph-image{max-height:65vh;object-fit:contain}
 .diagram-layout{grid-template-columns:minmax(190px,24%) minmax(0,1fr);height:clamp(380px,65vh,720px)}
 .detail-pre,pre,code{max-width:100%;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}
 @media(max-width:720px){.container{padding:12px!important}.diagram-layout{grid-template-columns:minmax(0,1fr);height:auto}.dfd-area{height:420px}.side-panel{max-height:220px}th,td{font-size:13px;padding:6px 5px}p,li{font-size:15px}}
}
</style>"""

EMBEDDED_REPORT_LIGHT = """<style id="threatcraft-embedded-light">
@media screen {
 html,body,.container {background:#fff!important;color:#203044}
 .section,.card,.metric,.diagram-section,.side-panel,.dfd-area,.detail-pre {background:#fff!important;border-color:#cbd4df}
 th {background:#eef2f7;border-color:#cbd4df}
 td {border-color:#d5dce5}
 div[style*="background:#f8fafc"],div[style*="background: #f8fafc"],div[style*="background:#f5f7fb"],div[style*="background:#e7ecf3"] {background:#fff!important}
}
</style>"""

def embedded_report_bytes(p,theme='dark'):
    html=p.read_text(encoding='utf-8-sig')
    if not re.search(r'<meta[^>]+name=["\']viewport["\']',html,re.I):
        html=re.sub(r'</head\s*>','<meta name="viewport" content="width=device-width, initial-scale=1"></head>',html,count=1,flags=re.I)
    html=re.sub(r'</head\s*>',lambda _:EMBEDDED_REPORT_STYLE+(EMBEDDED_REPORT_LIGHT if theme=='light' else '')+'</head>',html,count=1,flags=re.I)
    return html.encode('utf-8')

class Handler(BaseHTTPRequestHandler):
    def send_json(self,obj,code=200):
        b=json.dumps(obj,ensure_ascii=False,default=str).encode();self.send_response(code);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(b)
    def send_file(self,p,attachment=False,embedded=False,theme='dark'):
        if not p.is_file(): return self.send_error(404)
        b=embedded_report_bytes(p,theme) if embedded and p.suffix.lower()=='.html' else p.read_bytes();self.send_response(200);self.send_header('Content-Type',{'.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.html':'text/html; charset=utf-8'}.get(p.suffix.lower()) or mimetypes.guess_type(str(p))[0] or 'application/octet-stream');self.send_header('Content-Length',str(len(b)));self.send_header('X-Content-Type-Options','nosniff');self.send_header('Cache-Control','no-store')
        if attachment:self.send_header('Content-Disposition',f'attachment; filename="{p.name}"')
        self.end_headers();self.wfile.write(b)
    def do_GET(self):
        try:
            route=unquote(urlparse(self.path).path);parts=route.strip('/').split('/')
            if route=='/':return self.send_file(WEB/'index.html')
            if route in ('/app.js','/style.css'):return self.send_file(WEB/route[1:])
            if route=='/logo.png':return self.send_file(ROOT/'asset'/'logo.png')
            if route=='/workflow.png':return self.send_file(ROOT/'asset'/'WorkFlow-1.png')
            if route=='/example-report':return self.send_file(ROOT/'example'/'_ag_tmp_184849195185.html')
            if route=='/api/example':return self.send_json(read(ROOT/'smoke_output'/'attack_graph.json'))
            if len(parts)==3 and parts[:2]==['api','hierarchy']:
                return self.send_json(read(ROOT/'code'/'frontend'/domain(parts[2])/f'hierarchy_data_{parts[2]}.json'))
            if len(parts)==4 and parts[:2]==['api','library'] and parts[3] in LIBS:
                return self.send_json(read(default_lib(domain(parts[2]),parts[3])))
            if len(parts)==3 and parts[:2]==['api','job']:return self.send_json(public(JOBS[parts[2]]))
            if len(parts)==3 and parts[:2]==['api','result']:
                j=JOBS[parts[2]];ai=j.get('ai') or {}; risk=[]
                scenarios=(ai.get('functional_level_analysis') or {}).get('functional_scenarios') or []
                if scenarios:
                    a,_,_=modules(j['domain'])
                    risk=[a._calc_risk_level_fs(*(sc.get(k,'Negligible') for k in ('safety_impact','financial_impact','operational_impact','privacy_impact')),sc.get('overall_feasibility_rating','Medium')) for sc in scenarios]
                return self.send_json({'raw':j.get('result',{}),'full':j.get('full',{}),'ai':ai,'functional_risk_levels':risk,'files':files(j)})
            if len(parts)==3 and parts[0]=='output':
                j=JOBS[parts[1]];p=next((x for x in j['files'].values() if x.name==parts[2] and x.parent==j['dir']),None)
                if p:
                    query=parse_qs(urlparse(self.path).query)
                    return self.send_file(p,embedded=(p==j['files'].get('report') and query.get('view')==['embedded']),theme=query.get('theme',['dark'])[0])
            return self.send_error(404)
        except Exception as e:self.send_json({'error':str(e)},400)
    def do_POST(self):
        try:
            if self.headers.get('Content-Type','').split(';')[0]!='application/json':raise ValueError('JSON required')
            origin=self.headers.get('Origin');host=self.headers.get('Host');
            if origin and origin!='http://'+host:raise ValueError('Local origin required')
            size=int(self.headers.get('Content-Length','0'))
            if size>50*1024*1024:raise ValueError('Input too large')
            cfg=json.loads(self.rfile.read(size));route=urlparse(self.path).path
            if route=='/api/input':
                d=domain(cfg['domain']);j=new_job(d)
                if cfg.get('example'):j['tm7']=ROOT/'example'/({'automotive':'Automotive','ics':'ICS','enterprise':'Enterprise'}[d]+'_DFD.tm7')
                else:
                    name=safe_name(cfg['name']);
                    if not name.lower().endswith('.tm7'):raise ValueError('Select a TM7 file.')
                    j['tm7']=j['dir']/name;j['tm7'].write_bytes(decode(cfg['data']))
                parse_input(j);return self.send_json(public(j))
            if route=='/api/test':return self.send_json({'message':api_test(cfg)})
            j=JOBS[cfg['id']]
            if route=='/api/run' and j['status'] in ('ready','error'):
                task(j,rule,cfg);return self.send_json(public(j))
            if route=='/api/finalize' and j['status']=='mapping':
                task(j,finalize,cfg.get('selections',{}));return self.send_json(public(j))
            raise ValueError('Invalid action or analysis state.')
        except Exception as e:self.send_json({'error':str(e)},400)
    def log_message(self,fmt,*args): pass

def main():
    port=int(os.getenv('THREATCRAFT_PORT','8765'));server=ThreadingHTTPServer((os.getenv('THREATCRAFT_HOST','127.0.0.1'),port),Handler);url=f'http://127.0.0.1:{port}'
    print('ThreatCraft:',url,'\nPress Ctrl+C to stop.')
    if '--no-browser' not in sys.argv:threading.Timer(.5,lambda:webbrowser.open(url)).start()
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=='__main__': main()
