from __future__ import annotations
import base64, dataclasses, importlib, json, mimetypes, os, re, subprocess, sys, threading, time, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse, unquote, parse_qs, urlencode
from urllib.request import Request, urlopen
from functools import lru_cache
from datetime import datetime
from tempfile import TemporaryDirectory

if __package__:
    from . import dfd_builder
else:
    import dfd_builder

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
    # [Saved Results] Use host-local date and time; avoid collisions without random hashes.
    stem = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    key, suffix = stem, 0
    while True:
        p = RUNS / key
        try:
            p.mkdir(parents=True)
            break
        except FileExistsError:
            suffix += 1
            key = f'{stem}-{suffix:02d}'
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
            if 'cfg' in j: j['cfg'].pop('key',None) if j['status'] in ('complete','partial','error') else None
    accumulated = elapsed_seconds(j) if j['status']=='mapping' else 0.0
    j['analysis_clock']=(accumulated,time.monotonic())
    j.update(status='running',error=None); threading.Thread(target=worker,daemon=True).start()

def review_dfd_for_job(j, libs):
    from xml.etree.ElementTree import ParseError
    from threat_library.validate_dfd import read_tm7, review

    progress(j, 'Reviewing DFD dependencies…', 5)
    try:
        result = review(
            j['domain'], read_tm7(j['tm7']),
            asset_path=libs['asset'], dependency_path=libs['dep'],
        )
    except (OSError, ValueError, TypeError, KeyError, ParseError) as exc:
        result = {'domain':j['domain'], 'status':'error', 'error':str(exc), 'findings':[]}

    if result['status'] == 'complete':
        log(j, f"DFD dependency review: {len(result['findings'])} findings across {result['flow_count']} flows.")
    elif result['status'] == 'not_configured':
        log(j, 'DFD dependency review: the selected dependency library has no DFD review policy.')
    else:
        log(j, f"DFD dependency review failed: {result['error']}")

    destination = j['dir'] / FINAL_FILES['dfd_review']
    temporary = destination.with_suffix('.json.tmp')
    try:
        write(temporary, result)
        temporary.replace(destination)
    except OSError as exc:
        log(j, f"Could not save DFD dependency review: {exc}")
    else:
        j['files']['dfd_review'] = destination
        log(j, f"DFD dependency review saved: {destination.name}")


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
            if dest != p.resolve():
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
    for key,default in [('depth',30),('max_paths',500)]:
        cfg[key]=int(cfg.get(key,default));
        if cfg[key]<1: raise ValueError('Analysis options must be positive.')
    review_dfd_for_job(j, libs)
    out=p/'_ag_tmp_web.json'; report=p/'attack_report.html'
    cmd=[sys.executable,str(ROOT/'code'/'backend'/f'parse_attack_graph_{d}.py'),'--tm7',str(j['tm7']),'--type',mode,'--target',target,'--boundary',boundary,'--max-depth',str(cfg['depth']),'--out',str(out),'--no-render-merged-graph','--no-render-attack-tree','--detection-report',str(report)]
    for k,flag in [('asset','asset-map'),('threat','threat-map'),('av','attack-vector-map'),('dep','dependency-map'),('impact','impact-map')]: cmd += ['--'+flag,str(libs[k])]
    progress(j,'Running rule-based analysis…',10)
    r=subprocess.run(cmd,cwd=str(ROOT/'code'/'backend'),capture_output=True,text=True,encoding='utf-8',errors='replace')
    log(j,r.stdout);log(j,r.stderr)
    if r.returncode or not out.exists(): raise RuntimeError('Backend execution failed. Check the analysis log.')
    result=read(out); j['result']=result
    if not result.get('ok'): raise RuntimeError(str(result.get('reason','Analysis returned no result.')))
    j['files'].update(raw=out,report=report,pdf=report.with_suffix('.pdf'))
    save_attack_graph_png(j, graph_for_job(j)['svg'])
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

def mapped_cve_records(item):
    """Flatten existing library associations without treating them as confirmed findings."""
    found={}
    def add(entry,cwe=None):
        if isinstance(entry,str): entry={'id':entry}
        if not isinstance(entry,dict): return
        cid=str(entry.get('id') or entry.get('cve_id') or '').strip().upper()
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}',cid): return
        record=found.setdefault(cid,dict(entry,id=cid,source='local CWE/CVE library'))
        if cwe is not None:
            refs=record.setdefault('cwe_ids',[])
            if str(cwe) not in refs: refs.append(str(cwe))
    for key in ('cves','cve_list'):
        for entry in item.get(key) or []: add(entry)
    for cwe in item.get('cwes') or []:
        if isinstance(cwe,dict):
            for entry in cwe.get('cves') or []: add(entry,cwe.get('id'))
    return list(found.values())


def excluded_mapped_cves(item):
    """Exclude only explicit incompatible simple version ranges for one identified product."""
    categories=[c for c in item.get('categories',[]) if c.get('category')=='Software']
    if len(categories)!=1: return set()
    cat=categories[0]; product=str(cat.get('asset_kind','')).strip()
    version=str(cat.get('asset_kind_detail','')).strip()
    if not product or not re.fullmatch(r'\d+(?:\.\d+){1,3}',version): return set()
    def ver(v): return tuple(map(int,v.split('.'))) + (0,)*(4-len(v.split('.')))
    current=ver(version); excluded=set()
    vpat=r'(\d+(?:\.\d+){1,3})'
    for row in mapped_cve_records(item):
        desc=str(row.get('description',''))
        if not re.search(r'\b'+re.escape(product)+r'\b',desc,re.I): continue
        # Do not interpret disjoint branches, exceptions or complex version prose.
        if re.search(r'\b(?:except|unless|or|backport|versions? also)\b',desc,re.I): continue
        ranges=re.findall(r'\baffects\s+(?:all\s+)?(?:'+re.escape(product)+r'\s+)?(?:kernels?\s+)?'+vpat+r'\s*[–—-]\s*'+vpat,desc,re.I)
        before=re.findall(r'\baffects\s+(?:'+re.escape(product)+r'\s+)?(?:kernels?\s+)?before\s+'+vpat,desc,re.I)
        if len(ranges)==1 and not before:
            lo,hi=map(ver,ranges[0])
            if lo<=hi and not lo<=current<=hi: excluded.add(row['id'])
        elif len(before)==1 and not ranges and current>=ver(before[0]):
            excluded.add(row['id'])
    return excluded


def remove_excluded_cves(value,excluded):
    """Keep CWE and threat associations, omitting incompatible CVE references only."""
    if isinstance(value,dict):
        for k,v in list(value.items()):
            if k in ('cves','cve_list') and isinstance(v,list):
                value[k]=[r for r in v if str((r.get('id') or r.get('cve_id') or '') if isinstance(r,dict) else r).upper() not in excluded]
            remove_excluded_cves(value[k],excluded)
    elif isinstance(value,list):
        for v in value: remove_excluded_cves(v,excluded)


def filter_local_cve_inventory(mapping,j):
    for item in mapping:
        excluded=excluded_mapped_cves(item)
        if excluded:
            remove_excluded_cves(item,excluded)
            log(j,'[INFO] Excluded '+str(len(excluded))+' non-matching local CVE reference(s) for '+str(item.get('name','asset'))+'.')
        item['cves']=mapped_cve_records(item)


# [CVE review] Keep the complete mapped inventory for audit/display only.
# This separate view does not change the existing AI input, paths or risk ratings.
def cve_review_inventory(mapping):
    from copy import deepcopy
    inventories=[]
    for item in deepcopy(mapping):
        excluded=excluded_mapped_cves(item)
        records=[]
        for row in mapped_cve_records(item):
            record=dict(row)
            record['status']=('Version mismatch indicated by local data'
                              if row['id'] in excluded else 'Mapped candidate — applicability not confirmed')
            record['reference_url']='https://nvd.nist.gov/vuln/detail/'+row['id']
            records.append(record)
        inventories.append(records)
    return inventories


# [CVE review] Fetch public metadata automatically for the review inventory.
# Keep the data out of the attack-path generator and risk-scoring input.
_NVD_LOCK=threading.Lock()
_NVD_LAST_REQUEST=0.0
_NVD_CACHE={}
_NVD_CACHE_SECONDS=900


def _nvd_record(entry):
    cid=entry['id']
    descriptions=entry.get('descriptions') or []
    description=next((v.get('value') for v in descriptions if v.get('lang')=='en'),'')
    cvss=[]
    for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        for m in (entry.get('metrics') or {}).get(key,[]):
            d=m.get('cvssData') or {}
            if d.get('baseScore') is not None:
                cvss.append({'version':d.get('version'),'score':d['baseScore'],
                             'severity':d.get('baseSeverity') or m.get('baseSeverity'),
                             'source':m.get('source')})
    return {'id':cid,'description':description,'record_status':entry.get('vulnStatus'),
            'cvss':cvss,'published':entry.get('published'),'last_modified':entry.get('lastModified'),
            'retrieved_at':datetime.now().astimezone().isoformat(timespec='seconds'),
            'source':'NVD','reference_url':'https://nvd.nist.gov/vuln/detail/'+cid,
            'applicability':'Public record only — verify product/version applicability separately.'}


def _nvd_review_batch(ids):
    global _NVD_LAST_REQUEST
    ids=list(dict.fromkeys(ids))
    if not 1<=len(ids)<=100 or any(not re.fullmatch(r'CVE-\d{4}-\d{4,}',cid) for cid in ids):
        raise ValueError('Invalid CVE identifiers or batch size.')
    with _NVD_LOCK:
        now=time.monotonic()
        cached={cid:_NVD_CACHE[cid][1] for cid in ids
                if cid in _NVD_CACHE and now-_NVD_CACHE[cid][0]<_NVD_CACHE_SECONDS}
        missing=[cid for cid in ids if cid not in cached]
        if not missing:
            return cached
        delay=6.1-(time.monotonic()-_NVD_LAST_REQUEST)
        if delay>0:
            time.sleep(delay)
        _NVD_LAST_REQUEST=time.monotonic()
        url='https://services.nvd.nist.gov/rest/json/cves/2.0?'+urlencode({'cveIds':','.join(missing)})
        headers={'Accept':'application/json','User-Agent':'ThreatCraft-CVE-Review/1.0'}
        api_key=os.getenv('NVD_API_KEY','').strip()
        if api_key:
            headers['apiKey']=api_key
        req=Request(url,headers=headers)
        with urlopen(req,timeout=15) as res:
            data=json.loads(res.read(32_000_000))
        records={}
        for row in data.get('vulnerabilities') or []:
            entry=row.get('cve') or {}
            cid=entry.get('id')
            if cid in missing:
                records[cid]=_nvd_record(entry)
                _NVD_CACHE[cid]=(time.monotonic(),records[cid])
        return {**cached,**records}


def enrich_cve_review(inventories,j):
    """Automatic, non-destructive review enrichment; preserve all local candidates."""
    ids=list(dict.fromkeys(row['id'] for group in inventories for row in group))
    records={}; errors=set()
    for offset in range(0,len(ids),100):
        batch=ids[offset:offset+100]
        try:
            records.update(_nvd_review_batch(batch))
        except Exception:
            errors.update(batch)
            log(j,'[WARN] NVD batch lookup unavailable; local CVE candidates retained.')
            # Avoid repeated delays after a service outage or rate limit.
            errors.update(ids[offset+100:])
            break
    for group in inventories:
        for row in group:
            cid=row['id']
            if cid in records:
                row['nvd']=records[cid]
                row['nvd_lookup_status']='Retrieved'
            else:
                row['nvd_lookup_status']='Unavailable' if cid in errors else 'Not returned'
    return {'requested':len(ids),'retrieved':len(records),
            'unavailable':len(errors-set(records)),
            'not_returned':len(set(ids)-set(records)-errors),
            'checked_at':datetime.now().astimezone().isoformat(timespec='seconds')}


def functional_cve_review(full,ai):
    """Verify references already produced by Agent-2 against fetched public records.
    This reporting-only pass never creates CVE-to-scenario associations.
    """
    catalog={row['id']:row for asset in full.get('assets',[])
             for row in asset.get('review_cves',[])}
    section=ai.get('functional_level_analysis') or {}
    output=[]
    for index,scenario in enumerate(section.get('functional_scenarios') or []):
        references=[]
        for ref in scenario.get('cve_refs') or []:
            cid=str(ref.get('cve_id') or ref.get('id') or '' if isinstance(ref,dict) else ref).strip().upper()
            if cid not in catalog or any(r['id']==cid for r in references):
                continue
            row=catalog[cid]; nvd=row.get('nvd') or {}
            references.append({'id':cid,'lookup_status':row.get('nvd_lookup_status'),
                               'record_status':nvd.get('record_status'),'cvss':nvd.get('cvss',[]),
                               'last_modified':nvd.get('last_modified'),'source_url':row.get('reference_url'),
                               'applicability':'Not established by NVD record lookup alone'})
        output.append({'scenario_index':index,'scenario_id':scenario.get('scenario_id'),
                       'references':references})
    return output


class WebAnalysis:
    def __init__(self,j,a):
        self.j=j; self.a=a; cfg=j['cfg']; self.backend_path=ROOT/'code'/'backend'/f'parse_attack_graph_{j["domain"]}.py'
        self._report_html_path=str(j['files']['report']);self._raw_result_for_gemini=j['result']
        self._mapping_cache=j['mapping'];self._paths_cache=j['paths']
        for k,v in {'ai_provider':cfg.get('provider','gpt'),'llm_api_key':cfg.get('key',''),'ai_model':cfg.get('model',''),'tm7':j['tm7'],'mode':cfg['mode'],'target':cfg['target'],'boundary':cfg.get('boundary',''),'depth':cfg['depth'],'out_dir':j['dir'],'additional_info':cfg.get('additional_info','')}.items(): setattr(self,'v_'+k,val(v))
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

# [2.61 report/UI] Read existing rule-derived scores, separate from AI review IDs.
# No recalculation, no assumption that a model-assigned P-number identifies a rule path.
def existing_rule_risk(j):
    # Read only evidence belonging to this run; the raw and archived layouts
    # are both supported. Never assign these aggregate scores to AI review IDs.
    sys.path.insert(0, str(ROOT/'code'/'backend')) if str(ROOT/'code'/'backend') not in sys.path else None
    from report_risk import existing_rule_score_summary
    directory = j['dir']
    for path in (directory/'attack_graph_with_risk_temp.json',
                 directory/'_source'/'attack_graph_with_risk_temp.json',
                 directory/'analysis_result.json'):
        try:
            if not path.is_file() or path.is_symlink():
                continue
            data = read(path)
            if path.name == 'analysis_result.json':
                data = data.get('rule_risk_evidence')
            summary = existing_rule_score_summary(j.get('result', {}), data)
            if summary is not None:
                return summary
        except (OSError, ValueError, TypeError, KeyError):
            continue
    return None

# [Saved Results] One package contains the data needed to restore the UI.
SAVED_NAME = 'analysis_result.json'
SAVED_ID = re.compile(r'^(?:[a-fA-F0-9]{32}|[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(?:-[0-9]{2,})?)$')
FINAL_FILES = {'json':'attack_paths.json', 'csv':'attack_paths.csv', 'ai':'llm_analysis.json',
               'graph':'attack_graph.png', 'report':'attack_report.html', 'pdf':'attack_report.pdf',
               'saved':SAVED_NAME, 'dfd_review':'dfd_review.json'}

def saved_file(p, name):
    candidate = p / name
    return candidate if candidate.is_file() and not candidate.is_symlink() else None

def graph_for_job(j):
    from graph_render import render_graph_svg
    from report_risk import display_graph, render_graph_svg as render_original_graph

    raw = j.get('result', {})
    nodes, edges = display_graph(raw, j.get('dfd'))
    renderer = render_original_graph if j.get('preserve_graph') else render_graph_svg
    return {'nodes': nodes, 'edges': edges, 'svg': renderer(raw, nodes, edges)}


def save_attack_graph_png(j, svg):
    if not svg:
        return

    try:
        from resvg_py import svg_to_bytes
    except ImportError:
        log(j, '[WARN] Graph PNG requires resvg-py. Install it with python -m pip install resvg-py.')
        return

    from xml.etree.ElementTree import fromstring

    destination = j['dir'] / FINAL_FILES['graph']
    try:
        size = fromstring(svg).attrib
        zoom = min(2, 4096 / max(int(size['width']), int(size['height'])))
        png = svg_to_bytes(svg_string=svg, background='#ffffff', zoom=zoom,
                           sans_serif_family='Arial' if os.name == 'nt' else 'Liberation Sans')
        with TemporaryDirectory(dir=destination.parent) as work:
            temporary = Path(work) / destination.name
            temporary.write_bytes(png)
            temporary.replace(destination)
    except (OSError, SyntaxError, ValueError) as exc:
        log(j, f'[WARN] Could not save the graph PNG: {exc}')
        return
    j['files']['graph'] = destination


def refresh_report(j, backend, *, finalize=False):
    from report_risk import annotate_report_score_summary, replace_report_graph

    if j.get('preserve_graph'):
        return
    report = j['files'].get('report')
    if not report or not report.is_file():
        return
    try:
        original = report.read_bytes().decode('utf-8')
        svg = graph_for_job(j)['svg']
        updated = replace_report_graph(original, svg)
        if not finalize and (updated != original or not j['files'].get('graph')):
            save_attack_graph_png(j, svg)
        if finalize:
            updated = annotate_report_score_summary(updated, existing_rule_risk(j))
        if updated != original:
            with TemporaryDirectory(dir=report.parent) as work:
                temp_html = Path(work) / report.name
                temp_html.write_bytes(updated.encode('utf-8'))
                temp_html.replace(report)
    except OSError as exc:
        log(j, f'[WARN] Report HTML: {exc}')
        return

    pdf = report.with_suffix('.pdf')
    try:
        if (finalize and j['files'].get('ai')) or not pdf.is_file() or report.stat().st_mtime_ns > pdf.stat().st_mtime_ns:
            if finalize:
                progress(j, 'Generating final report…', 95)
            with TemporaryDirectory(dir=report.parent) as work:
                temp_pdf = Path(work) / pdf.name
                if backend._convert_html_to_pdf(report, temp_pdf) and temp_pdf.is_file():
                    temp_pdf.replace(pdf)
                else:
                    log(j, '[WARN] Could not refresh the report PDF. A PDF renderer is required.')
    except Exception as exc:
        log(j, f'[WARN] PDF: {exc}')
    if pdf.is_file():
        j['files']['pdf'] = pdf

def saved_directory(key):
    if not isinstance(key, str) or not SAVED_ID.fullmatch(key):
        raise ValueError('Invalid result folder.')
    p = RUNS / key
    if p.is_symlink() or not p.is_dir() or p.resolve().parent != RUNS.resolve():
        raise ValueError('Saved result folder was not found.')
    return p

def saved_data(p):
    package = saved_file(p, SAVED_NAME)
    if package:
        data = read(package)
    else:
        raw, full = saved_file(p, '_ag_tmp_web.json'), saved_file(p, 'attack_paths.json')
        if not raw or not full:
            raise ValueError('No completed analysis result in this folder.')
        af = saved_file(p, 'llm_analysis.json')
        data = {'raw':read(raw), 'full':read(full), 'ai':read(af) if af else {}, 'dfd':None}
    if not isinstance(data, dict) or not isinstance(data.get('raw'), dict) or not isinstance(data.get('full'), dict):
        raise ValueError('Invalid saved result data.')
    if not data['raw'].get('ok') or 'attack_paths' not in data['full']:
        raise ValueError('Incomplete result.')
    if not any(saved_file(p, name) for name in ('attack_report.html', 'attack_report.pdf')):
        raise ValueError('Report was not saved.')
    ai = data.get('ai') or {}
    if not isinstance(ai, dict):
        raise ValueError('Invalid AI result.')
    # Domain metadata for new runs; legacy folders can be identified from their schema.
    d = data.get('domain') or (data['full'].get('meta') or {}).get('domain')
    if d not in DOMAINS:
        d = next((name for name, key in [('automotive','vehicle_level_review'),
                                         ('ics','ics_level_review'),('enterprise','enterprise_level_review')]
                  if key in ai), None)
    if d not in DOMAINS:
        filename = str(data['raw'].get('tm7_path') or '').lower()
        d = next((name for name in DOMAINS if name in filename), None)
    data['domain'] = d
    return data

def list_saved_results():
    entries = []
    if not RUNS.is_dir():
        return entries
    for p in RUNS.iterdir():
        if not SAVED_ID.fullmatch(p.name) or p.is_symlink() or not p.is_dir():
            continue
        if p.name in JOBS and JOBS[p.name].get('status') not in ('complete','partial'):
            continue
        try:
            data = saved_data(p)
            raw = data['raw']
            entries.append({'id':p.name,'domain':data.get('domain'),
                            'target':raw.get('target_asset_name'), 'mode':raw.get('mode'),
                            'date':data.get('saved_at') or datetime.fromtimestamp(p.stat().st_mtime).strftime('%Y-%m-%d %H:%M:%S')})
        except (OSError, ValueError, TypeError):
            continue
    return sorted(entries, key=lambda x:x['date'], reverse=True)

def load_saved_result(key, fallback_domain=None):
    p = saved_directory(key)
    if key in JOBS:
        j = JOBS[key]
        if j.get('status') not in ('complete','partial'):
            raise ValueError('Analysis is not complete.')
        return j
    data = saved_data(p)
    d = domain(data.get('domain') or fallback_domain)
    ff = {k:v for k,n in FINAL_FILES.items() if (v:=saved_file(p,n))}
    j = {'id':key,'domain':d,'dir':p,'status':'partial' if data.get('status')=='partial' else 'complete','progress':100,
         'message':'Saved partial results loaded (AI incomplete)' if data.get('status')=='partial' else 'Saved results loaded','logs':['Saved results loaded (no AI/API call).'],
         'elements':[],'dfd':data.get('dfd'),'files':ff,
         'result':data['raw'],'full':data['full'],'ai':data.get('ai') or {},
         'analysis_clock':(float(data.get('elapsed_seconds') or 0),None)}
    _, _, backend = modules(d)
    if not j['dfd'] and (original_name := j['result'].get('tm7_path')):
        source = p / '_source'
        name = safe_name(original_name)
        tm7 = saved_file(p, name) or (saved_file(source, name) if not source.is_symlink() else None)
        if tm7 and tm7.suffix.lower() == '.tm7':
            j['tm7'] = tm7
            try:
                parse_input(j)
            except (OSError, SyntaxError, ValueError) as exc:
                log(j, f'[WARN] Could not load archived DFD: {exc}')
    from report_risk import prune_report_fields
    prune_report_fields(j['ai'])
    j['rule_path_risk_summary'] = existing_rule_risk(j)
    # Keep the original drawing for the archived Automotive result.
    j['preserve_graph'] = d == 'automotive' and key == '2026-12-10_15-52-11'
    refresh_report(j, backend)
    JOBS[key] = j
    return j

def save_result_snapshot(j):
    p = j['dir']
    risk = existing_rule_risk(j)
    j['rule_path_risk_summary'] = risk
    package = {'version':1,'domain':j['domain'],'saved_at':datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
               'elapsed_seconds':int(elapsed_seconds(j)), 'dfd':j.get('dfd'),
               'raw':j.get('result',{}),'full':j.get('full',{}),'ai':j.get('ai') or {},
               'rule_path_risk_summary':risk, 'status':j.get('status','complete')}
    # Keep original evaluation evidence within the snapshot for later auditing.
    risk_file = saved_file(p, 'attack_graph_with_risk_temp.json')
    if risk_file:
        package['rule_risk_evidence'] = read(risk_file)
    temporary = p / (SAVED_NAME + '.tmp')
    write(temporary, package)
    temporary.replace(p / SAVED_NAME)
    j['files']['saved'] = p / SAVED_NAME
    # Intermediate raw data and the copied inputs are kept together, off the
    # top-level result list, rather than deleting potentially useful evidence.
    source_files = [p/'_ag_tmp_web.json',p/'attack_graph_with_risk_temp.json']
    tm7 = j.get('tm7')
    if isinstance(tm7, Path) and tm7.parent == p:
        source_files.append(tm7)
    source_files.extend(v for v in j.get('libs',{}).values() if isinstance(v,Path) and v.parent == p)
    import shutil
    source = p / '_source'
    for item in dict.fromkeys(source_files):
        if item.is_file() and not item.is_symlink():
            source.mkdir(exist_ok=True)
            destination = source / item.name
            if not destination.exists():
                shutil.move(str(item),str(destination))
                if item == tm7: j['tm7'] = destination
                if item == p/'_ag_tmp_web.json': j['files'].pop('raw',None)


def finalize(j,selections):
    a,m,b=modules(j['domain']); cfg=j['cfg']; p=j['dir']; result=j['result']
    progress(j,'Enumerating paths…',45)
    mapping=make_mapping(j,selections)
    # [CVE review] Capture candidates before the existing analysis filter.
    review_inventory=cve_review_inventory(mapping)
    filter_local_cve_inventory(mapping,j); j['mapping']=mapping
    a._build_tactic_map(read(j['libs']['threat']).get('UnifiedKillChain',{}))
    ni={n['node_id']:a.PathNode(n) for n in result.get('nodes',[]) if n.get('node_id')}
    raw=result.get('paths',[]); paths=a.enumerate_single_cycle_paths(raw,ni,max_paths=cfg['max_paths']);j['paths']=paths
    meta={'domain':j['domain'],'project':cfg.get('project',''),'tm7':str(j['tm7']),'mode':cfg['mode'],'target':cfg['target'],'boundary':cfg.get('boundary',''),'raw_path_count':len(raw)}
    full=a.build_full_json(mapping,paths,meta)
    # Export the unfiltered references separately from cves (AI input).
    for asset, candidates in zip(full.get('assets',[]),review_inventory):
        asset['review_cves']=candidates
    j['full']=full
    jp=p/'attack_paths.json'; cp=p/'attack_paths.csv'; write(jp,full);cp.write_text(a.build_full_csv(mapping,paths),encoding='utf-8-sig');j['files'].update(json=jp,csv=cp)
    by_guid={m['asset_guid']:m for m in mapping}; by_name={m['name']:m for m in mapping}
    enrich=dict(result); enrich['nodes']=[]
    enrich['mapped_asset_details']=[dict(m, asset_name=m['name']) for m in mapping]
    for n in result.get('nodes',[]):
        n=dict(n); mm=by_guid.get(n.get('asset_guid')) or by_name.get(n.get('asset_name'),{})
        for k in ('category','asset_type','asset_kind','asset_kind_detail','asset_kind_full','categories','asset_properties','cwes','cves','cwe_count','threats','threat_count','source'):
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
    # [CVE review] Verify existing Agent-2 references for the saved review output.
    # Do not revise the generated scenario, attack mechanisms, feasibility or risk.
    full['functional_cve_review']=functional_cve_review(full,j.get('ai') or {})
    write(jp,full)
    refresh_report(j, b, finalize=True)
    ai_requested = bool(cfg.get('key') or cfg.get('provider')=='ollama')
    ai_data = j.get('ai') or {}
    system = next((v for k, v in ai_data.items() if k.endswith('_level_review') and isinstance(v, dict)), {})
    functional = ai_data.get('functional_level_analysis') or {}
    system_ok = isinstance(system.get('path_reviews'), list) and bool(system['path_reviews'])
    functional_ok = isinstance(functional, dict) and isinstance(functional.get('functional_scenarios'), list) and bool(functional['functional_scenarios'])
    j['status'] = 'partial' if ai_requested and not (system_ok and functional_ok) else 'complete'
    if j['status'] == 'partial':
        message = 'Rule-based results saved; AI analysis incomplete. See Analysis Log.'
        log(j, '[ERROR] AI analysis did not return the required result sections.')
    else:
        message = 'Done'
    stop_analysis_clock(j)
    save_result_snapshot(j)
    progress(j,message,100)

def api_test(cfg):
    provider=cfg.get('provider') or 'gpt'; model=cfg.get('model') or {'gpt':'gpt-6-luna','gemini':'gemini-3.1-flash-lite-preview','ollama':'llama3.1:8b'}[provider]; key=cfg.get('key','')
    if provider=='gemini':
        from google import genai
        from google.genai import types
        if not key: raise ValueError('Enter an API key.')
        r=genai.Client(api_key=key).models.generate_content(model=model,contents='Reply with exactly: OK',config=types.GenerateContentConfig(max_output_tokens=10));return r.text
    from openai import OpenAI
    messages=[{'role':'user','content':'Reply with exactly: OK'}]
    if provider=='ollama':
        url=key or os.getenv('OLLAMA_BASE_URL','http://localhost:11434/v1/');url=url.rstrip('/');url=url if url.endswith('/v1') else url+'/v1';c=OpenAI(base_url=url,api_key='ollama',timeout=25)
        return c.chat.completions.create(model=model,messages=messages,max_tokens=10).choices[0].message.content
    if not key: raise ValueError('Enter an API key.')
    c=OpenAI(api_key=key,timeout=25)
    if model.startswith('gpt-6'):
        return c.chat.completions.create(model=model,messages=messages,max_completion_tokens=128).choices[0].message.content
    return c.chat.completions.create(model=model,messages=messages,max_tokens=10).choices[0].message.content

# Responsive screen-only styles for the embedded report.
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

def embedded_report_html(html,theme='dark'):
    if not re.search(r'<meta[^>]+name=["\']viewport["\']',html,re.I):
        html=re.sub(r'</head\s*>','<meta name="viewport" content="width=device-width, initial-scale=1"></head>',html,count=1,flags=re.I)
    html=re.sub(r'</head\s*>',lambda _:EMBEDDED_REPORT_STYLE+(EMBEDDED_REPORT_LIGHT if theme=='light' else '')+'</head>',html,count=1,flags=re.I)
    return html

def report_bytes(p, embedded=False, theme='dark'):
    from report_overview import format_saved_report
    html = format_saved_report(p)
    if embedded:
        html = embedded_report_html(html, theme)
    return html.encode('utf-8')

class Handler(BaseHTTPRequestHandler):
    def send_json(self,obj,code=200):
        b=json.dumps(obj,ensure_ascii=False,default=str).encode();self.send_response(code);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(b)
    def send_file(self,p,attachment=False,embedded=False,theme='dark',report=False):
        if not p.is_file(): return self.send_error(404)
        b=report_bytes(p,embedded,theme) if report else p.read_bytes();self.send_response(200);self.send_header('Content-Type',{'.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.html':'text/html; charset=utf-8'}.get(p.suffix.lower()) or mimetypes.guess_type(str(p))[0] or 'application/octet-stream');self.send_header('Content-Length',str(len(b)));self.send_header('X-Content-Type-Options','nosniff');self.send_header('Cache-Control','no-store')
        if attachment:self.send_header('Content-Disposition',f'attachment; filename="{p.name}"')
        self.end_headers();self.wfile.write(b)
    def do_GET(self):
        try:
            route=unquote(urlparse(self.path).path);parts=route.strip('/').split('/')
            if route in ('/dfd-builder.js', '/dfd-builder.css') or route.startswith('/api/dfd-builder/job/'):
                return dfd_builder.get(self, route)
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
            if route=='/api/saved-results':return self.send_json(list_saved_results())
            if len(parts)==3 and parts[:2]==['api','job']:return self.send_json(public(JOBS[parts[2]]))
            if len(parts)==3 and parts[:2]==['api','result']:
                j=JOBS[parts[2]];ai=j.get('ai') or {}; risk=[]
                scenarios=(ai.get('functional_level_analysis') or {}).get('functional_scenarios') or []
                if scenarios:
                    risk=[sc.get('risk_level','Not assessed') for sc in scenarios]
                return self.send_json({'raw':j.get('result',{}),'full':j.get('full',{}),'ai':ai,'functional_risk_levels':risk,'rule_path_risk_summary':j.get('rule_path_risk_summary') or existing_rule_risk(j),'files':files(j),'graph':graph_for_job(j)})
            if len(parts)==3 and parts[0]=='output':
                j=JOBS[parts[1]];p=next((x for x in j['files'].values() if x.name==parts[2] and x.parent==j['dir']),None)
                if p:
                    query=parse_qs(urlparse(self.path).query)
                    return self.send_file(p,embedded=query.get('view')==['embedded'],
                                          theme=query.get('theme',['dark'])[0],report=p==j['files'].get('report'))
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
            if route in ('/api/dfd-builder/generate', '/api/dfd-builder/preview'):
                return dfd_builder.post(self, route, cfg)
            if route=='/api/input':
                d=domain(cfg['domain']);j=new_job(d)
                if cfg.get('example'):j['tm7']=ROOT/'example'/({'automotive':'Automotive','ics':'ICS','enterprise':'Enterprise'}[d]+'_DFD.tm7')
                else:
                    name=safe_name(cfg['name']);
                    if not name.lower().endswith('.tm7'):raise ValueError('Select a TM7 file.')
                    j['tm7']=j['dir']/name;j['tm7'].write_bytes(decode(cfg['data']))
                parse_input(j);return self.send_json(public(j))
            if route=='/api/load-result':return self.send_json(public(load_saved_result(cfg.get('id'),cfg.get('domain'))))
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
