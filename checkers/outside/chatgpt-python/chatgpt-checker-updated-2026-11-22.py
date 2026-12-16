#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Independent Python AEIIEA record-contract 0.3.0 conformance checker.

Written from CONTRACT_SPEC_V0_3.md, its published schemas and vectors, and
INTERFACE.md, without any AEIIEA implementation, repository or network access.
Run with the case-file path passed by runner/run.py (from the package root).
Uses only Python's standard library and the locally installed OpenSSL binary
for RFC 3161 cryptographic checks prescribed by §7.5.
"""
import base64
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from decimal import Decimal

ROOT = Path.cwd()
SCHEMAS = ROOT / 'shared/assurance/schemas/published'
MISSING = object()


class InvalidCallerMap(ValueError):
    """The map is a caller argument; §6.7 assigns its refusal exit code 64."""

HEX64 = re.compile(r'[0-9a-f]{64}\Z')
COMMIT = re.compile(r'[0-9a-f]{40}\Z')
SHA = re.compile(r'sha256:[0-9a-f]{64}\Z')
SEMVER = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z')
CV = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+\Z')
STAMP = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?Z\Z')
SEALED = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z\Z')
GENERATED = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{3})?)?(?:Z|([+-])([0-9]{2}):([0-9]{2}))\Z')
IDENTITY = ('artifactType','schemaVersion','sessionId','source','origin','intent','createdBy')
CORE_FLAGS = ('contentCommitment','publisherSignature','trustedTimestamp','externalWitness','custodyIntegrity')
IDS = ('bundle-integrity','record-bytes','commitment','identity','key','projection-consistency','schema','references','claims')
SPEC_KINDS = {
 'symposium_session': {'prefix':'symposium', 'slug':'metadata.topic', 'runs':['runtime','calibration','canonical'],
   'schemas':{'1.3.0':('bcef5b90','bdb07eb7'),'1.4.0':('adc721c0','bdb07eb7')}, 'profile':'symposium', 'sealed':'1.4.0'},
 'source_capture': {'prefix':'source-capture','slug':'capturedFrom.publisher.label','runs':['capture'],
   'schemas':{'0.1.0':('80aa1dee','e933fed8')},'profile':None},
 'reading': {'prefix':'reading','slug':None,'runs':['reading'],
   'schemas':{'0.1.0':('96e6ac72','2a00ddfd')},'profile':None},
 'model_snapshot': {'prefix':'model-snapshot','slug':'capturedFrom.repository','runs':['capture'],
   'schemas':{'0.1.0':('18e3b827','bad850a6')},'profile':None},
}
SCHEMA_BY_PREFIX = {p.name[:8]:p for p in SCHEMAS.glob('*.json')}


def member(obj, key):
    return obj.get(key,MISSING) if isinstance(obj,dict) else MISSING


def nested(obj,*ks):
    for k in ks:
        obj=member(obj,k)
    return obj


def js_truthy(v):
    if v is MISSING or v is None or v is False: return False
    if isinstance(v,(int,float)) and not isinstance(v,bool) and (v==0 or math.isnan(v)): return False
    if isinstance(v,str) and not v: return False
    return True


def same(a,b):
    if a is MISSING or b is MISSING: return a is b
    if isinstance(a,bool) or isinstance(b,bool): return type(a)==type(b) and a==b
    if isinstance(a,(int,float)) and isinstance(b,(int,float)): return a==b
    if type(a)!=type(b): return False
    if isinstance(a,dict): return a.keys()==b.keys() and all(same(a[k],b[k]) for k in a)
    if isinstance(a,list): return len(a)==len(b) and all(same(x,y) for x,y in zip(a,b))
    return a==b


def js_keys(d):
    """ECMAScript Object.keys ordering (numeric array indices first)."""
    numeric=[]; regular=[]
    for k in d:
        if k.isascii() and k.isdecimal() and str(int(k))==k and int(k)<2**32-1:
            numeric.append(k)
        else: regular.append(k)
    return sorted(numeric,key=int)+regular


def duplicate_reject(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate JSON member')
        d[k]=v
    return d


def reject_constant(v): raise ValueError('non-JSON number')


def strict_obj(b):
    try:
        text=b.decode('utf-8','strict')
        if text.startswith('\ufeff'): return None
        obj=json.loads(text,object_pairs_hook=duplicate_reject,parse_int=lambda s: float(s),
                       parse_float=float,parse_constant=reject_constant)
        return obj if isinstance(obj,dict) else None
    except (ValueError,UnicodeDecodeError,OverflowError): return None


def map_obj(b):
    """Annex A.3 / G36: the supplied resolution map follows JSON.parse.

    Unlike bundle objects, the commit map currently permits replacement of
    invalid UTF-8 and keeps the last duplicate property. This is explicitly
    recorded as a *known gap*, not inherited by any evidence file.
    """
    try:
        x=json.loads(b.decode('utf-8','replace'),object_pairs_hook=dict,
                     parse_int=lambda s:float(s),parse_float=float,
                     parse_constant=reject_constant)
        return x if isinstance(x,dict) else None
    except (ValueError,OverflowError):return None


def line_obj(b):
    try:
        s=b.decode('utf-8','strict')
    except UnicodeDecodeError: return None
    if s.endswith('\n'): s=s[:-1]
    if not s.strip() or '\n' in s: return None
    return strict_obj(s.encode('utf-8'))


def mdays(year,month):
    if month in (1,3,5,7,8,10,12):return 31
    if month in (4,6,9,11):return 30
    if month==2: return 29 if year%4==0 and (year%100!=0 or year%400==0) else 28
    return 0


def valid_clock(y,mo,day,h,mi,sec):
    return 1<=int(mo)<=12 and 1<=int(day)<=mdays(int(y),int(mo)) and 0<=int(h)<=23 and 0<=int(mi)<=59 and 0<=int(sec)<=59


def valid_stamp(v):
    if not isinstance(v,str):return False
    m=STAMP.fullmatch(v)
    return bool(m and valid_clock(*m.groups()))


def valid_sealed(v):return isinstance(v,str) and bool(SEALED.fullmatch(v)) and valid_stamp(v)


def valid_generated(v):
    if not isinstance(v,str):return False
    m=GENERATED.fullmatch(v)
    if not m:return False
    y,mo,day,h,mi,sec,sign,oh,om=m.groups()
    return valid_clock(y,mo,day,h,mi,sec or '00') and (not sign or (int(oh)<=23 and int(om)<=59))


def compare_semver(a,b,strict=False):
    # §1.4 permits leading zeros for numeric comparison; §4.2's sealed-key
    # selector explicitly does not. The two grammars must not be conflated.
    if not isinstance(a,str) or not (SEMVER if strict else CV).fullmatch(a):return None
    return tuple(map(int,a.split('.')))>=tuple(map(int,b.split('.')))


def sha256(data):return hashlib.sha256(data).hexdigest()


def utf16_sortkey(v):return v.encode('utf-16-be','surrogatepass')


def read_checksum(data):
    try:s=data.decode('utf-8','strict')
    except UnicodeError:return None
    if not s or not s.endswith('\n'):return None
    lines=s[:-1].split('\n'); out=[];last=None
    for line in lines:
        m=re.fullmatch(r'([0-9a-f]{64}) [ *]([^\r\n\u2028\u2029]+)',line)
        if not m:return None
        path=m.group(2)
        if last is not None and utf16_sortkey(path)<=utf16_sortkey(last):return None
        out.append((m.group(1),path)); last=path
    return out


def js_number(v):
    """ECMAScript shortest round-trip double presentation for JSON number hashing.
    Uses Python's correctly rounded shortest representation, then ES decimal/exponent rules.
    """
    if not math.isfinite(v):return 'null'
    if v==0:return '0'
    s=repr(float(v)).lower()
    d=Decimal(s)
    if Decimal('1e-6')<=abs(d)<Decimal('1e21'):
        out=format(d,'f')
        if '.' in out:out=out.rstrip('0').rstrip('.')
        return out
    norm=d.normalize();t=format(norm,'e');mant,exp=t.split('e')
    mant=mant.rstrip('0').rstrip('.') if '.' in mant else mant
    ex=int(exp)
    return mant+'e'+('+' if ex>=0 else '-')+str(abs(ex))


def js_string(v):
    result='"'
    escapes={'"':'\\"','\\':'\\\\','\b':'\\b','\f':'\\f','\n':'\\n','\r':'\\r','\t':'\\t'}
    for c in v:
        x=ord(c)
        if c in escapes: result+=escapes[c]
        elif x<32 or (0xD800<=x<=0xDFFF):result+='\\u%04x'%x
        else:result+=c
    return result+'"'


def js_stringify(v):
    if v is None:return 'null'
    if v is True:return 'true'
    if v is False:return 'false'
    if isinstance(v,str):return js_string(v)
    if isinstance(v,(float,int)):return js_number(float(v))
    if isinstance(v,list):return '['+','.join(js_stringify(x) for x in v)+']'
    if isinstance(v,dict):return '{'+','.join(js_string(k)+':'+js_stringify(v[k]) for k in js_keys(v))+'}'
    raise ValueError('not JSON')


def js_to_string(v):
    """ECMA-262 String() for the modelKey member in Annex A.6.

    Distinct from JSON.stringify: for example, String(true) is 'true',
    String([1,2]) is '1,2', and String({}) is '[object Object]'.
    """
    if v is MISSING:return 'undefined'
    if v is None:return 'null'
    if v is True:return 'true'
    if v is False:return 'false'
    if isinstance(v,str):return v
    if isinstance(v,(float,int)):
        return js_number(float(v))
    if isinstance(v,list):
        return ','.join('' if x is None or isinstance(x,list) and not x else js_to_string(x) for x in v)
    if isinstance(v,dict):return '[object Object]'
    return str(v)


def get_slug(record, kind, session=None):
    slug_path=kind.get('slug') if kind else None
    v=nested(record,*(slug_path.split('.') if slug_path else ['_no_slug']))
    if v is MISSING or v is None or v is False or v=='' or (type(v) in (int,float) and v==0): s='session'
    elif isinstance(v,str):s=v
    else:return None
    return re.sub('[^A-Za-z0-9]+','-',s)[:40].lower()


def validate_schema(instance, schema):
    """Validation of precisely the schema keyword subset in §6.5."""
    if not isinstance(schema,dict):raise ValueError('schema not object')
    supported={'$schema','$id','$comment','title','description','examples','type','required','properties',
               'additionalProperties','enum','const','pattern','minLength','maxLength','items','minItems','allOf','if','then','else'}
    if any(k not in supported for k in schema):raise ValueError('unsupported schema keyword')
    typ=schema.get('type')
    checks={'object':lambda v:isinstance(v,dict),'array':lambda v:isinstance(v,list),
      'string':lambda v:isinstance(v,str),'number':lambda v:isinstance(v,(int,float)) and not isinstance(v,bool),
      'integer':lambda v:isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v) and v.is_integer(),
      'boolean':lambda v:isinstance(v,bool),'null':lambda v:v is None}
    if typ is not None:
        kinds=typ if isinstance(typ,list) else [typ]
        if not any(checks[t](instance) for t in kinds):return False
    if 'enum' in schema and not any(same(instance,x) for x in schema['enum']):return False
    if 'const' in schema and not same(instance,schema['const']):return False
    if isinstance(instance,dict):
        if any(k not in instance for k in schema.get('required',[])):return False
        props=schema.get('properties',{})
        for k,v in instance.items():
            if k in props:
                if not validate_schema(v,props[k]):return False
            elif schema.get('additionalProperties',True) is False:return False
            elif isinstance(schema.get('additionalProperties'),dict) and not validate_schema(v,schema['additionalProperties']):return False
    if isinstance(instance,str):
        if len(instance)<schema.get('minLength',0) or len(instance)>schema.get('maxLength',2**64):return False
        if 'pattern' in schema:
            p=schema['pattern'].replace('$','\\Z') if schema['pattern'].endswith('$') else schema['pattern']
            if re.search(p,instance,flags=re.ASCII) is None:return False
    if isinstance(instance,list):
        if len(instance)<schema.get('minItems',0):return False
        if 'items' in schema and not all(validate_schema(item,schema['items']) for item in instance):return False
    for sub in schema.get('allOf',[]):
        if not validate_schema(instance,sub):return False
    if 'if' in schema:
        branch='then' if validate_schema(instance,schema['if']) else 'else'
        if branch in schema and not validate_schema(instance,schema[branch]):return False
    return True


def resolve(record,files,map_doc):
    iv=member(record,'instrumentVersion')
    st=member(iv,'codeCommit')
    snap_bytes=files.get('instrument/snapshot.json')
    has_snap=snap_bytes is not None
    snap=strict_obj(snap_bytes) if has_snap else None
    carried=sha256(snap_bytes) if has_snap else None
    expected=None
    if st is None:
        state='not-expected' if has_snap else 'commit-unknown'
    elif not isinstance(st,str) or not COMMIT.fullmatch(st):
        state='commit-malformed'
    elif map_doc is None or st not in member(map_doc,'commits'):
        state='not-covered'
    else:
        expected=map_doc['commits'][st]
        if expected=='absent':state='not-expected' if has_snap else 'absent-proven'
        elif not has_snap:state='required-missing'
        elif snap is None:state='unreadable'
        elif carried != expected:state='mismatch'
        else:state='present'
    result={
       'present':('pass','ok',None),
       'absent-proven':('pass','historical_snapshot_not_committed',('not_checked','historical_snapshot_not_committed')),
       'commit-malformed':('fail','commit_malformed',('not_checked','commit_malformed')),
       'commit-unknown':('not_checked','producer_commit_unknown',('not_checked','producer_commit_unknown')),
       'not-covered':('unresolved','archive_coverage_unresolved',('unresolved','archive_coverage_unresolved')),
       'required-missing':('fail','snapshot_missing_required',('not_checked','snapshot_missing_required')),
       'unreadable':('fail','snapshot_unreadable',('not_checked','snapshot_unreadable')),
       'mismatch':('fail','snapshot_mismatch',('not_checked','snapshot_mismatch')),
       'not-expected':('fail','snapshot_not_expected',('not_checked','snapshot_not_expected')),
    }[state]
    return {'state':state,'expected':expected,'snap':snap,'carried':carried,'source':result[:2],'material':result[2]}


def projection(record,line,custody,record_path,record_bytes,format_version,profile,res,profile_missing=False):
    """§6.3 derived bundle object, with generator-owned members excluded."""
    r=record;l=line;c=custody
    def nullish(x):return None if x is MISSING else x
    def rv(k):return nullish(member(r,k))
    def lv(k):return nullish(member(l,k))
    s=res['snap'] if res else None
    sha=lv('sha256'); timestamp=lv('timestamp')
    source_match=isinstance(sha,str) and bool(SHA.fullmatch(sha))
    assurance={'contentCommitment':source_match,'publisherSignature':False,'trustedTimestamp':False,
               'externalWitness':False,'custodyIntegrity':False}
    if profile:
        if format_version=='0.1':
            assurance['instrumentMatch']=bool(s is not None and js_truthy(member(s,'fingerprints')) and js_truthy(member(r,'instrumentVersion')))
        else:
            assurance['instrumentMatch']=bool(res and res['state']=='present' and s is not None and js_truthy(member(s,'fingerprints')) and js_truthy(member(r,'instrumentVersion')))
    code_commit=member(member(r,'instrumentVersion'),'codeCommit')
    code_commit=code_commit if profile and isinstance(code_commit,str) else None
    instrument=None
    if profile:
        if format_version=='0.1':
            instrument={'file':'instrument/snapshot.json','note':member(s,'note') if isinstance(member(s,'note'),str) else None}
        elif res:
            instrument={'resolution':res['state'],'snapshot':res['expected'],
                        'file':'instrument/snapshot.json' if s is not None else None,
                        'note':member(s,'note') if isinstance(member(s,'note'),str) else None}
    ret={
      'bundleVersion':format_version,
      'record': {'id':rv('sessionId'),'artifactType':rv('artifactType'),'schemaVersion':rv('schemaVersion'),
           'source':rv('source'),'origin':rv('origin'),'intent':rv('intent'),'createdBy':rv('createdBy'),
           'runType':lv('runType'),'key':lv('key'),'file':record_path,'bytes':len(record_bytes)},
      'commitment':{'algorithm':'sha256','value':sha,'over':'the exact bytes of record.file',
             'carriedIn':'index/'+str(timestamp)[:10]+'.line.jsonl'},
      'assurance':assurance,
      'provenance':{'producer':{'source':rv('source'),'createdBy':rv('createdBy')},
          'code':{'repository':member(c,'repository') if isinstance(member(c,'repository'),str) else None,
                  'commit':code_commit,'carried':False},
          'instrument':instrument,'custody':{'file':'provenance/custody.json'}},
      'relations':member(r,'relations') if format_version=='0.3' and isinstance(member(r,'relations'),list) else [],
      'disclosure':member(r,'accessPolicy') if isinstance(member(r,'accessPolicy'),str) else 'public',
      'verification':{'procedure':'VERIFY.md','profile':'symposium-session-assurance' if profile else None,
                      'profileVersion': '0.2.0' if profile else None},
    }
    if format_version=='0.1' and profile:
        ret['verification']['profileVersion']='0.1.0'
    if format_version in ('0.2','0.3'):
        sres=res['source'] if res else ('not_checked','inputs_unavailable')
        mat=res['material'] if res else ('not_checked','inputs_unavailable')
        statuses=[sres[0]]+([mat[0]] if mat else [])
        verdict='fail' if 'fail' in statuses else ('unresolved' if 'unresolved' in statuses else ('partial' if 'not_checked' in statuses else 'pass'))
        codes=[]
        for x in (sres,mat):
            if x and x[1]!='ok' and x[1] not in codes:codes.append(x[1])
        if not profile:
            if profile_missing:verdict='partial';codes=['profile_missing']
            else:verdict='pass';codes=[]
        ret['verification']['verdict']=verdict
        ret['verification']['codes']=codes
    return ret


def strip_projection(d, version, unresolved=False):
    if not isinstance(d,dict):return d
    d=dict(d);d.pop('generatedAt',None);d.pop('generatedBy',None)
    v=member(d,'verification')
    if isinstance(v,dict):
        v=v.copy();v.pop('verifier',None)
        if unresolved:v.pop('verdict',None);v.pop('codes',None)
        d['verification']=v
    if version=='0.3':d.pop('notCarried',None)
    if unresolved:
        a=member(d,'assurance')
        if isinstance(a,dict):a=a.copy();a.pop('instrumentMatch',None);d['assurance']=a
        p=member(d,'provenance')
        if isinstance(p,dict):p=p.copy();p.pop('instrument',None);d['provenance']=p
    return d


def valid_map(doc):
    if not isinstance(doc,dict) or member(doc,'mapVersion')!='0.1' or member(doc,'path')!='symposium/src/instrument-fingerprints.json':return False
    heads=nested(doc,'scope','heads'); commits=member(doc,'commits')
    return (isinstance(heads,list) and bool(heads) and all(isinstance(s,str) and COMMIT.fullmatch(s) for s in heads)
           and isinstance(commits,dict) and all(COMMIT.fullmatch(k) and (v=='absent' or isinstance(v,str) and HEX64.fullmatch(v)) for k,v in commits.items()))


def check_instrument(r,s):
    iv=member(r,'instrumentVersion')
    if not isinstance(iv,dict):return ('fail','instrument_block_absent')
    if s is None:return ('not_checked','snapshot_absent')
    fp=member(s,'fingerprints')
    if not isinstance(fp,dict):return ('fail','snapshot_malformed')
    def eq(va,vb):return same(va,vb)
    def guard(a,b):
        if not eq(a,b):raise ValueError('instrument mismatch')
    try:
        ak=nested(iv,'auditor','key')
        ae=member(nested(fp,'auditors','byKey'),ak) if isinstance(ak,str) else MISSING
        if ae is MISSING:raise ValueError('auditor missing')
        for field,target in [('modelId','modelId'),('provider','provider'),('samplingParams','sampling')]:
            guard(nested(iv,'auditor',field),member(ae,target))
        for field in ('system','assessmentTemplate'):
            guard(nested(iv,'auditor','promptHashes',field),nested(fp,'auditor','promptHashes',field))
        for field in ('validationHash','completeness'):
            guard(nested(iv,'auditor',field),nested(fp,'auditor',field))
        for field in ('engineVersion','sourceHash'):
            guard(nested(iv,'heuristics',field),nested(fp,'heuristics',field))
        guard(nested(iv,'dialogue','systemPromptHash'),nested(fp,'dialogue','systemPromptHash'))
        cond=nested(iv,'dialogue','conditions')
        for field in ('turnPromptHash','tokenPolicy','contextTurns'):
            guard(member(cond,field),nested(fp,'dialogue',field))
        if isinstance(cond,dict):
            cloned={k:v for k,v in cond.items() if k!='conditionHash'}
            expected='sha256:'+sha256(js_stringify(cloned).encode('utf-8'))
            guard(member(cond,'conditionHash'),expected)
        guidance=member(cond,'structuralGuidance')
        if isinstance(guidance,list) and all(isinstance(item,dict) and isinstance(member(item,'key'),str) for item in guidance):
            keys=[item['key'] for item in guidance]
        else:
            models=nested(r,'metadata','models')
            keys=[item['key'] for item in models if isinstance(item,dict) and isinstance(member(item,'key'),str)] if isinstance(models,list) else []
        seats=nested(iv,'dialogue','models'); seats=seats if isinstance(seats,list) else []
        if not keys or len(keys)!=len(seats):raise ValueError('model list')
        fmodels=nested(fp,'dialogue','models')
        for i,k in enumerate(keys):
            fmodel=member(fmodels,k)
            if fmodel is MISSING:raise ValueError('model unknown')
            vmodel=seats[i]
            for field in ('modelId','provider','temperature','requestProfile'):
                guard(member(vmodel,field),member(fmodel,field))
            expected_guidance=None
            if isinstance(guidance,list):
                for item in guidance:
                    if isinstance(item,dict) and member(item,'key')==k:
                        expected_guidance=member(item,'structuralGuidance')
                        if expected_guidance is MISSING: expected_guidance=None
                        break
            actual_guidance=member(fmodel,'structuralGuidance')
            if actual_guidance is MISSING:actual_guidance=None
            guard(expected_guidance,actual_guidance)
        preset_key=nested(cond,'preset','key')
        if isinstance(preset_key,str):
            preset=member(member(fp,'presets'),preset_key)
            if preset is MISSING:raise ValueError('preset missing')
            for fld in ('turns','auditMinTurns','auditInterval'):
                guard(nested(cond,'preset',fld),member(preset,fld))
        guard(nested(iv,'narrator','systemPromptHash'),nested(fp,'narrator','systemPromptHash'))
        final=nested(r,'diagnostics','finalAudit')
        if isinstance(final,dict):guard(member(final,'policy'),nested(fp,'policies','auditSchedule','final'))
    except (ValueError,TypeError,OverflowError):return ('fail','instrument_mismatch')
    return ('pass','ok')


def check_run(r,l):
    reason=member(r,'stopReason')
    if not isinstance(reason,str) or not reason:return ('fail','stop_reason_absent')
    if member(l,'runType')!='canonical':return ('pass','ok')
    if reason in ('run_timeout','force_stopped'):return ('fail','canonical_abnormal_ending')
    if not (member(member(r,'summary'),'isRunning') is False and
            member(nested(r,'summary','auditor'),'auditInProgress') is False and
            type(member(nested(r,'summary','narrator'),'inFlight')) in (float,int) and
            member(nested(r,'summary','narrator'),'inFlight')==0):return ('fail','canonical_unsettled')
    return ('pass','ok')


def check_invariants(r,s):
    if s is None:return ('not_checked','snapshot_absent')
    fp=member(s,'fingerprints')
    if nested(fp,'policies','auditSchedule','final')=='terminal':
        final=nested(r,'diagnostics','finalAudit')
        if not (isinstance(final,dict) and member(final,'policy')=='terminal' and
                isinstance(member(final,'ran'),bool) and member(final,'reason') is not MISSING):
            return ('fail','invariant_violated')
    falls=nested(r,'diagnostics','requestFallbacks')
    if falls is not MISSING and falls is not None:
        transcript=member(r,'transcript')
        if not isinstance(transcript,list):return ('fail','invariant_violated')
        counts={}
        for item in transcript:
            fallback=member(item,'requestFallback')
            if fallback is MISSING or not (fallback is None or isinstance(fallback,str)):
                return ('fail','invariant_violated')
            k=member(item,'modelKey')
            if isinstance(fallback,str) and fallback and js_truthy(k):
                # Annex A.6 uses String(modelKey), not JSON.stringify(modelKey).
                name=js_to_string(k)
                counts[name]=counts.get(name,0)+1
        if not same(falls,counts):return ('fail','invariant_violated')
    if nested(fp,'policies','startOrder','defaultOpenerPolicy') not in (MISSING,None):
        opener=nested(r,'metadata','opener')
        if not isinstance(opener,dict) or not isinstance(member(opener,'policy'),str):
            return ('fail','invariant_violated')
    return ('pass','ok')


def gather_files(folder):
    files={}
    for base,dirs,names in os.walk(folder,followlinks=False):
        dirs[:]=[d for d in dirs if not (Path(base)/d).is_symlink()]
        for name in names:
            p=Path(base)/name
            if p.is_symlink() or not p.is_file():continue
            files[p.relative_to(folder).as_posix()]=p.read_bytes()
    return files


def check_bundle(inputs):
    target=inputs['bundle']
    if not isinstance(target,str) or re.search(r'[A-Za-z][A-Za-z0-9+.-]*://',target) or not (ROOT/target).is_dir():
        return {'verdict':'refused','checks':[]}
    folder=ROOT/target
    files=gather_files(folder)
    rs=sorted(k for k in files if re.fullmatch(r'record/[^/]+',k))
    ls=sorted(k for k in files if re.fullmatch(r'index/[^/]+\.line\.jsonl',k))
    record_bytes=files[rs[0]] if len(rs)==1 else None
    record=strict_obj(record_bytes) if record_bytes is not None else None
    line=line_obj(files[ls[0]]) if len(ls)==1 else None
    B=strict_obj(files['bundle.json']) if 'bundle.json' in files else None
    C=strict_obj(files['provenance/custody.json']) if 'provenance/custody.json' in files else None
    kind=SPEC_KINDS.get(member(record,'artifactType')) if isinstance(member(record,'artifactType'),str) else None
    profile=kind is not None and kind['profile']=='symposium'
    profile_missing=isinstance(record,dict) and kind is None
    checks=[]
    def add(id,status='pass',code='ok'):
        checks.append({'id':id,'status':status,'code':code})
    def result(id, test):
        try:
            s,c=test()
            add(id,s,c)
        except Exception:
            add(id,'fail','check_threw')

    map_doc=None
    if inputs.get('map') is not None:
        if not isinstance(inputs['map'],str):raise InvalidCallerMap()
        mp=ROOT/inputs['map']
        try:
            if not mp.is_file():raise InvalidCallerMap()
            map_doc=map_obj(mp.read_bytes())
        except OSError:raise InvalidCallerMap() from None
        if not valid_map(map_doc):raise InvalidCallerMap()
    res=resolve(record,files,map_doc) if profile else None

    def check1():
        if not files:return ('fail','folder_empty')
        if B is None:return ('fail','bundle_json_unreadable')
        if member(B,'bundleVersion') not in ('0.1','0.2','0.3'):return ('fail','bundle_version_unknown')
        checksum=files.get('checksums.sha256')
        rows=read_checksum(checksum) if checksum is not None else None
        if rows is None:return ('fail','checksums_unreadable')
        names=set()
        for want,p in rows:
            if p=='checksums.sha256':return ('fail','checksums_unreadable')
            names.add(p)
            if p not in files or sha256(files[p])!=want:return ('fail','checksums_mismatch')
        if any(p!='checksums.sha256' and p not in names for p in files):return ('fail','checksums_mismatch')
        return ('pass','ok')
    result(IDS[0],check1)

    def check2():
        if not rs:return ('fail','record_file_missing')
        if len(rs)>1:return ('fail','record_file_ambiguous')
        if B is not None and not same(nested(B,'record','bytes'),len(record_bytes)):
            return ('fail','record_size_mismatch')
        return ('pass','ok')
    result(IDS[1],check2)

    def check3():
        if len(rs)!=1:return ('not_checked','inputs_unavailable')
        if not ls:return ('fail','index_line_missing')
        if len(ls)>1:return ('fail','index_line_ambiguous')
        if line is None:return ('fail','index_line_unparseable')
        when=member(line,'timestamp')
        if valid_stamp(when) and ls[0]!='index/'+when[:10]+'.line.jsonl':
            return ('fail','index_line_misfiled')
        if member(line,'sha256')!='sha256:'+sha256(record_bytes):return ('fail','commitment_mismatch')
        return ('pass','ok')
    result(IDS[2],check3)

    def check4():
        if record is None or line is None:return ('not_checked','inputs_unavailable')
        for key in IDENTITY:
            a=member(record,key)
            if not isinstance(a,str) or not a or not same(a,member(line,key)):
                return ('fail','identity_mismatch')
        return ('pass','ok')
    result(IDS[3],check4)

    def check5():
        if record is None or line is None or len(rs)!=1:return ('not_checked','inputs_unavailable')
        prefix=member(C,'keyPrefix')
        if not isinstance(prefix,str):prefix=''
        a,b,c=(member(record,'artifactType'),member(record,'schemaVersion'),member(line,'runType'))
        if not (isinstance(a,str) and isinstance(b,str) and isinstance(c,str)):
            return ('fail','key_mismatch')
        if member(line,'key')!=prefix+a+'/'+b+'/'+c+'/'+rs[0].split('/')[-1]:
            return ('fail','key_mismatch')
        if kind and kind.get('sealed') and compare_semver(b,kind['sealed'],strict=True):
            time=member(record,'exportedAt')
            slug=get_slug(record,kind)
            if not valid_sealed(time) or slug is None:return ('fail','key_mismatch')
            expect=kind['prefix']+'-'+slug+'-'+sha256(record_bytes)[:16]+'-'+time.replace(':','').replace('.','')+'.json'
            if rs[0].split('/')[-1]!=expect:return ('fail','key_mismatch')
        return ('pass','ok')
    result(IDS[4],check5)

    def check6():
        if B is None or len(rs)!=1 or line is None:return ('not_checked','inputs_unavailable')
        if not valid_generated(member(B,'generatedAt')) or not isinstance(member(B,'generatedBy'),dict) or any(k not in ('tool','toolVersion','codeCommit') for k in B['generatedBy']):
            return ('fail','generator_metadata_invalid')
        fmt=member(B,'bundleVersion')
        if fmt not in ('0.1','0.2','0.3'):return ('not_checked','inputs_unavailable')
        if record is None or not valid_stamp(member(line,'timestamp')):return ('fail','kernel_underivable')
        derived=projection(record,line,C,rs[0],record_bytes,fmt,profile,res,profile_missing)
        uncertain=(profile and fmt in ('0.2','0.3') and res['state']=='not-covered' and
                   nested(B,'provenance','instrument','resolution')!='not-covered')
        a=strip_projection(B,fmt,uncertain)
        b=strip_projection(derived,fmt,uncertain)
        if not same(a,b):return ('fail','projection_mismatch')
        if uncertain:return ('not_checked','resolution_not_covered')
        return ('pass','ok')
    result(IDS[5],check6)

    def check7():
        if record is None or line is None:return ('not_checked','inputs_unavailable')
        if kind:
            version=member(record,'schemaVersion')
            if not isinstance(version,str) or version not in kind['schemas']:
                return ('fail','schema_version_unlisted')
            pair=kind['schemas'][version]
        else:pair=('bcef5b90','bdb07eb7')
        specs=[]
        for p,local in zip(pair,('schemas/envelope.schema.json','schemas/index-line.schema.json')):
            published=SCHEMA_BY_PREFIX.get(p)
            if published is None or sha256(published.read_bytes())!=published.stem:
                return ('fail','check_threw')
            if files.get(local)!=published.read_bytes():return ('fail','schema_copy_differs')
            specs.append(strict_obj(published.read_bytes()))
        if not validate_schema(record,specs[0]) or not validate_schema(line,specs[1]):return ('fail','schema_rejected')
        return ('pass','ok')
    result(IDS[6],check7)

    def check8():
        if B is None:return ('not_checked','inputs_unavailable')
        bc=nested(B,'provenance','code','commit')
        if bc is not None and (not isinstance(bc,str) or not COMMIT.fullmatch(bc)):
            return ('fail','commit_malformed')
        if profile and record is not None:
            stated=member(member(record,'instrumentVersion'),'codeCommit')
            if stated is MISSING or not (stated is None or isinstance(stated,str) and COMMIT.fullmatch(stated)):
                return ('fail','commit_malformed')
            actual=stated if isinstance(stated,str) else None
            if actual!=bc:return ('fail','commit_mismatch')
        rel=member(record,'relations') if record is not None else MISSING
        links=[] if rel is MISSING or rel==[] else rel
        if not isinstance(links,list):return ('fail','relations_malformed')
        seen=set();targetset=set()
        for link in links:
            if not isinstance(link,dict) or set(link)!={'type','target'}:return ('fail','relations_malformed')
            type_value=link['type']; target=link['target']
            if type_value not in ('derivedFrom','partOf'):return ('fail','relations_malformed')
            if not isinstance(target,dict) or set(target)!={'sha256'} or not isinstance(target['sha256'],str) or not SHA.fullmatch(target['sha256']):
                return ('fail','relations_malformed')
            pair=(type_value,target['sha256'])
            if pair in seen:return ('fail','relations_malformed')
            seen.add(pair);targetset.add(target['sha256'])
        if links and not compare_semver(member(record,'contractVersion'),'0.3.0'):
            return ('fail','relations_need_newer_contract')
        fmt=member(B,'bundleVersion')
        linked={p for p in files if p.startswith('linked/')}
        if fmt!='0.3':
            if links:return ('fail','relations_need_newer_format')
            if linked:return ('fail','linked_unnamed')
            # Proceed to last-step precedence.
        else:
            if not links:return ('fail','relations_absent')
            for p in sorted(linked):
                if not re.fullmatch(r'linked/[0-9a-f]{64}',p):return ('fail','linked_unnamed')
                if 'sha256:'+p[7:] not in targetset:return ('fail','linked_unnamed')
            notcarried=member(B,'notCarried')
            if notcarried is not MISSING:
                if not isinstance(notcarried,list):return ('fail','not_carried_malformed')
                seen_not=set()
                for entry in notcarried:
                    if not isinstance(entry,dict) or set(entry)!={'target','reason'}:return ('fail','not_carried_malformed')
                    t=entry['target'];reason=entry['reason']
                    if not isinstance(t,dict) or set(t)!={'sha256'} or not isinstance(t['sha256'],str):
                        return ('fail','not_carried_malformed')
                    if reason not in ('not_servable','too_large') or not SHA.fullmatch(t['sha256']) or t['sha256'] not in targetset:
                        return ('fail','not_carried_malformed')
                    if 'linked/'+t['sha256'][7:] in linked or t['sha256'] in seen_not:
                        return ('fail','not_carried_malformed')
                    seen_not.add(t['sha256'])
            missing=False
            for link in links:
                target=link['target']['sha256']
                p='linked/'+target[7:]
                if p in linked:
                    if sha256(files[p])!=target[7:]:return ('fail','relation_target_mismatch')
                else:missing=True
        cv=member(record,'contractVersion') if record is not None else MISSING
        if cv is not MISSING and cv not in ('0.2.0','0.3.0'):
            return ('not_checked','contract_unknown')
        if fmt=='0.3' and missing:return ('not_checked','link_not_carried')
        return ('pass','ok')
    result(IDS[7],check8)

    def check9():
        if B is None:return ('not_checked','inputs_unavailable')
        a=member(B,'assurance')
        if not isinstance(a,dict):return ('fail','assurance_flags_absent')
        for flag in CORE_FLAGS:
            if flag not in a:return ('fail','assurance_flags_malformed')
        for flag in js_keys(a):
            v=a[flag]
            if not isinstance(v,bool):return ('fail','assurance_flags_malformed')
            if flag=='contentCommitment' and v and checks[2]['status']!='pass':
                return ('fail','claim_unsupported')
            if flag in CORE_FLAGS and flag!='contentCommitment' and v:return ('fail','claim_unsupported')
            if flag not in CORE_FLAGS and not (profile and flag=='instrumentMatch'):
                return ('fail','claim_unsupported')
        return ('pass','ok')
    result(IDS[8],check9)

    if record is not None:
        if profile_missing:
            add('profile','not_checked','profile_missing')
        elif kind and kind['profile'] is None:
            add('profile','pass','core_by_design')
        elif profile:
            if res is None:add('source','not_checked','inputs_unavailable')
            else:add('source',*res['source'])
            iv=member(record,'instrumentVersion')
            if not isinstance(iv,dict):add('instrument','fail','instrument_block_absent')
            elif res is not None and res['material'] is not None:add('instrument',*res['material'])
            else:add('instrument',*check_instrument(record,res['snap'] if res else None))
            add('run',*check_run(record,line))
            if res is not None and res['material'] is not None:add('invariants',*res['material'])
            else:add('invariants',*check_invariants(record,res['snap'] if res else None))
    statuses=[c['status'] for c in checks]
    verdict='fail' if 'fail' in statuses else ('unresolved' if 'unresolved' in statuses else ('partial' if 'not_checked' in statuses else 'pass'))
    return {'verdict':verdict,'checks':checks}


def check_refusal(inputs):
    p=inputs.get('target')
    if isinstance(p,str) and not re.search(r'[A-Za-z][A-Za-z0-9+.-]*://',p) and (ROOT/p).is_dir():
        return check_bundle({'bundle':p,'map':None})
    return {'verdict':'refused','checks':[]}


def check_filename(i):
    topic=i.get('topic'); art=i.get('artifactType');version=i.get('schemaVersion');run=i.get('runType')
    sid=i.get('sessionId');when=i.get('saveTime')
    if not all(isinstance(s,str) for s in (art,version,run,sid,when)):
        return {'refused':True}
    if topic is None or topic is False or topic=='' or type(topic) in (int,float) and topic==0:s='session'
    elif isinstance(topic,str):s=topic
    else:return {'refused':True}
    sl=re.sub(r'[^A-Za-z0-9]+','-',s)[:40].lower()
    prefix=art.replace('_','-')
    if art.endswith('_session'):prefix=prefix[:-len('-session')]
    if not art:prefix='artifact'
    idtail=sid[sid.rfind('_')+1:]
    if not idtail:idtail=sid[-16:]
    stamp=when.replace(':','').replace('.','')
    fn=f'{prefix}-{sl}-{idtail}-{stamp}.json'
    if len(fn)>200 or '..' in fn or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*\.json',fn):
        return {'refused':True}
    return {'filename':fn,'key':f'{art}/{version}/{run}/{fn}','dayFile':f'manifest/{art}/{when[:10]}.jsonl'}


def parse_inventory(b):
    try:s=b.decode('utf-8','strict')
    except UnicodeError:return None
    if not s or not s.endswith('\n'):return None
    entries={};last=None
    for line in s[:-1].split('\n'):
        m=re.fullmatch(r'(manifest/[a-z0-9_-]+/[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl) ([A-Za-z0-9_-]+) sha256:([0-9a-f]{64})',line)
        if not m:return None
        path,version,digest=m.groups()
        if last is not None and utf16_sortkey(path)<=utf16_sortkey(last):return None
        if len(version)%4==1:return None
        try:
            raw=base64.urlsafe_b64decode(version+'='*((-len(version))%4))
            if len(raw)<1 or len(raw)>1024 or base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')!=version:return None
            decoded=raw.decode('utf-8','strict')
        except (ValueError,UnicodeError):return None
        entries[path]=(decoded,digest)
        last=path
    return entries


def check_coverage(i):
    names=['line_parsed','record_digest','archive_path','inventory_parsed','path_listed','manifest_available',
           'manifest_version','manifest_digest','line_present']
    steps=[];out={'steps':steps,'path':None};ended=False
    def add(step,status):steps.append({'code':step,'status':status})
    def stop(n,status,code,outcome):
        nonlocal ended
        add(names[n],status)
        for name in names[n+1:]:add(name,'not_checked')
        out.update({'code':code,'outcome':outcome});ended=True
    def getbytes(k):
        value=i.get(k)
        if not isinstance(value,str):return None
        p=ROOT/value
        try:return p.read_bytes() if p.is_file() else None
        except OSError:return None
    raw=getbytes('line')
    l=line_obj(raw) if raw is not None else None
    if not isinstance(l,dict) or not isinstance(member(l,'artifactType'),str) or not re.fullmatch(r'[a-z][a-z0-9_]*',l['artifactType']) or not valid_stamp(member(l,'timestamp')) or not isinstance(member(l,'sha256'),str) or not SHA.fullmatch(l['sha256']) or not isinstance(member(l,'key'),str) or not l['key']:
        stop(0,'refused','line_malformed','refused');return out
    add(names[0],'ok')
    b=getbytes('record')
    if b is None or l['sha256']!='sha256:'+sha256(b):
        stop(1,'refused','record_digest_mismatch','refused');return out
    add(names[1],'ok')
    path='manifest/'+l['artifactType']+'/'+l['timestamp'][:10]+'.jsonl';out['path']=path
    add(names[2],'ok')
    inv=getbytes('inventory'); entries=parse_inventory(inv) if inv is not None else None
    if entries is None:stop(3,'refused','inventory_malformed','refused');return out
    add(names[3],'ok')
    if path not in entries:stop(4,'not_covered','path_not_listed','not_covered');return out
    add(names[4],'ok')
    data=getbytes('dayFile')
    if data is None:
        stop(5,'not_checked','manifest_unavailable','not_checked');return out
    add(names[5],'ok')
    version,digest=entries[path]
    if i.get('dayFileVersion')!=version:
        stop(6,'refused','manifest_version_mismatch','refused');return out
    add(names[6],'ok')
    if sha256(data)!=digest:
        stop(7,'refused','manifest_digest_mismatch','refused');return out
    add(names[7],'ok')
    if data and not data.endswith(b'\n'):
        stop(8,'refused','manifest_incomplete','refused');return out
    compare=raw[:-1] if raw.endswith(b'\n') else raw
    if compare in data.split(b'\n'):
        add(names[8],'ok');out.update({'outcome':'covered','code':'covered'})
    else:
        add(names[8],'not_covered');out.update({'outcome':'not_covered','code':'line_absent'})
    return out


def openssl(*args):
    p=subprocess.run(['openssl',*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                     check=False,timeout=18)
    return p.returncode,p.stdout.decode('utf-8','replace'),p.stderr.decode('utf-8','replace')


def hex_message(text):
    """Read the 32-byte RFC 3161 message imprint from OpenSSL's human-readable dump."""
    m=re.search(r'Message data:\s*\n((?:\s*[0-9a-fA-F]{4}\s*-\s*[^\n]*\n)+)',text)
    if not m:return None
    pieces=[]
    for row in m.group(1).splitlines():
        # Ignore the ASCII rendering that follows the double-space divider.
        row=re.sub(r'^\s*[0-9a-fA-F]{4}\s*-\s*','',row)
        hex_part=row.split('  ')[0]
        pieces.extend(re.findall(r'(?<![0-9a-fA-F])[0-9a-fA-F]{2}(?![0-9a-fA-F])',hex_part))
    value=''.join(pieces).lower()
    return value if len(value)==64 else None


def read_ossl_nonce(text):
    m=re.search(r'^\s*Nonce:\s*(0x[0-9a-fA-F]+)',text,re.M)
    return m.group(1).upper().replace('0X','0x') if m else None


def read_ossl_policy(text):
    m=re.search(r'^\s*Policy OID:\s*([0-9.]+)',text,re.M)
    return m.group(1) if m else None


def cert_count(pem):return pem.count(b'-----BEGIN CERTIFICATE-----')


def policy_trust_fingerprint(certfile):
    code,out,_=openssl('x509','-in',certfile,'-noout','-fingerprint','-sha256')
    match=re.search(r'=([0-9A-F:]{95})',out)
    return ('sha256:'+match.group(1).replace(':','').lower()) if code==0 and match else None


def normalize_cert_name(name):
    name=re.sub(r'([A-Za-z]+)\s*=\s*',r'\1=',name)
    return re.sub(r'="([^"]+)"',r'=\1',name)

def check_witness(i):
    """§7.5: require a pinned root, validated request/reply/signature/path/algorithms."""
    refused={'outcome':'not_established'}
    package=ROOT/i['package']
    inventory=ROOT/i['inventory'];response=ROOT/i['token']
    request=ROOT/i['request'] if isinstance(i.get('request'),str) else None
    if not inventory.is_file():
        return {'outcome':'not_checked'}
    digest=sha256(inventory.read_bytes())
    if inventory.stem!=digest or (isinstance(i.get('digest'),str) and i['digest']!=digest):return refused
    if not package.is_file() or not response.is_file():return {'outcome':'not_checked'}
    # §7.5: no request is not a failed check. It prevents an established
    # result, but a *separate* demonstrable failure (e.g. a malformed response
    # or wrong imprint) still outranks that missing input.
    request_missing=request is None or not request.is_file()
    with tempfile.TemporaryDirectory(prefix='aeiiea-witness-local-') as tmp:
        tmp=Path(tmp)
        try:
            with tarfile.open(package,'r:gz') as tf:
                def extract(name):
                    info=tf.getmember(name.removesuffix(' (inside the package)'))
                    if not info.isfile():return None
                    inp=tf.extractfile(info)
                    return inp.read() if inp else None
                cert_paths=[m.name for m in tf.getmembers() if m.isfile() and m.name.endswith('.pem')]
                rootpath=next((n for n in cert_paths if '/trust/digicert/root-' in n),None)
                chainpath=next((n for n in cert_paths if '/trust/digicert/chain-' in n),None)
                rootdata=extract(i['root']) if 'made by the reader' not in i['root'] else None
                chaindata=extract(i['chain']) if isinstance(i.get('chain'),str) else (extract(chainpath) if chainpath else None)
                if 'made by the reader' in i['root']:
                    rootdata=extract(rootpath) if rootpath else None
                    if rootdata and chaindata:rootdata=rootdata+chaindata
        except (OSError,KeyError,tarfile.TarError,AttributeError):return {'outcome':'not_checked'}
        if rootdata is None or chaindata is None:return {'outcome':'not_checked'}
        rootfile=tmp/'root.pem';chainfile=tmp/'untrusted.pem';rootfile.write_bytes(rootdata);chainfile.write_bytes(chaindata)
        # The trust file is refused, BEFORE consulting any supplied token, unless one cert only.
        blocks=re.findall(br'-----BEGIN ([^-]+)-----',rootdata)
        if blocks!=[b'CERTIFICATE'] or cert_count(rootdata)!=1:
            return {'outcome':'not_established','refusedBeforeTheTool':True}
        fingerprint=policy_trust_fingerprint(rootfile)
        pin='sha256:552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988'
        if fingerprint!=pin:return {'outcome':'not_established','rootFingerprintPinned':False}
        if request_missing:
            request_imprint=None
            nonce=None
        else:
            rc,q,_=openssl('ts','-query','-in',request,'-text')
            if rc!=0 or not re.search(r'Hash Algorithm:\s*sha256\b',q,re.I):return refused
            request_imprint=hex_message(q)
            if not request_imprint or request_imprint!=digest:return refused
            nonce=read_ossl_nonce(q)
            if not nonce:return refused
        rc,replytext,_=openssl('ts','-reply','-in',response,'-text')
        if rc!=0 or not re.search(r'Status:\s*Granted\.',replytext):return refused
        tokenfile=tmp/'token.der'
        rc,_,_=openssl('ts','-reply','-in',response,'-token_out','-out',tokenfile)
        if rc!=0:return refused
        rc,ttext,_=openssl('ts','-reply','-in',tokenfile,'-token_in','-text')
        if rc!=0:return refused
        token_imprint=hex_message(ttext)
        if token_imprint!=digest:return refused
        if not request_missing and read_ossl_nonce(ttext)!=nonce:return refused
        oid=read_ossl_policy(ttext)
        if oid!='2.16.840.1.114412.7.1':return refused
        time_match=re.search(r'^\s*Time stamp:\s*(.+?)\s*$',ttext,re.M)
        if not time_match:return refused
        try:
            instant=dt.datetime.strptime(time_match.group(1),'%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc)
            time_iso=instant.strftime('%Y-%m-%dT%H:%M:%SZ')
            attime=int(dt.datetime.fromisoformat(i['attime'].replace('Z','+00:00')).timestamp())
        except (ValueError,TypeError,OverflowError):return refused
        if not request_missing:
            rc,_,_=openssl('ts','-verify','-attime',str(attime),'-queryfile',request,'-in',response,
                           '-CAfile',rootfile,'-untrusted',chainfile)
            if rc!=0:return refused
        certsfile=tmp/'token-certs.pem'
        rc,_,_=openssl('pkcs7','-inform','DER','-in',tokenfile,'-print_certs','-out',certsfile)
        if rc!=0:return refused
        token_count=cert_count(certsfile.read_bytes())
        signerfile=tmp/'signer.pem'
        rc,_,_=openssl('cms','-verify','-inform','DER','-in',tokenfile,'-noverify','-signer',signerfile,'-out',os.devnull)
        if rc!=0:return refused
        # §7.5 (22 Nov): all DN rendering uses the precise, published UTF-8
        # comma/space form, not OpenSSL's version-dependent 'oneline' form.
        nameopt='utf8,sep_comma_plus_space'
        rc,subj,_=openssl('x509','-in',signerfile,'-noout','-subject','-nameopt',nameopt)
        if rc!=0:return refused
        signer=subj.strip().removeprefix('subject=')
        # §7.5 step 8: a path can be built from intermediates carried in the
        # signed token as well as from the separate chain file. Neither is a
        # trust anchor. The only trust anchor is rootfile, independently pinned.
        poolfile=tmp/'pool.pem'
        poolfile.write_bytes(certsfile.read_bytes()+b'\n'+chaindata)
        rc,verify_text,_=openssl('verify','-attime',str(attime),'-purpose','timestampsign','-show_chain',
                            '-nameopt',nameopt,'-CAfile',rootfile,'-untrusted',poolfile,signerfile)
        if rc!=0:return refused
        path=[]
        for line in verify_text.splitlines():
            m=re.search(r'\bdepth=\d+:\s*(.*)',line)
            if m:
                name=re.sub(r'\s+\((?:untrusted|trusted)\)\s*$','',m.group(1)).strip()
                path.append(name)
        if not path:return refused
        # Signature and digest algorithms, not merely a successful chain.
        rc,cms_text,_=openssl('cms','-cmsout','-print','-inform','DER','-in',tokenfile)
        if rc!=0:return refused
        # Check the token uses RSA signing with SHA-256, not just the imprint.
        if not re.search(r'digestAlgorithm:.*?algorithm:\s*sha256\b',cms_text,re.S):return refused
        if not re.search(r'signatureAlgorithm:.*?algorithm:\s*rsaEncryption\b',cms_text,re.S):return refused
        # Inspect signer/intermediate/anchor certs on the path. OpenSSL's -verify
        # has already pinned the path; the following enforces its approved algorithms.
        certfiles=[]
        for text in re.findall(br'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                               certsfile.read_bytes(),re.S):
            f=tmp/('cert'+str(len(certfiles))+'.pem');f.write_bytes(text);certfiles.append(f)
        # A path certificate may have come from either source, so examine all
        # available certificates instead of just those packaged in the token.
        for text in re.findall(br'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                               chaindata,re.S):
            f=tmp/('cert'+str(len(certfiles))+'.pem');f.write_bytes(text);certfiles.append(f)
        certinfo={}
        for f in certfiles+[rootfile]:
            xrc,sout,_=openssl('x509','-in',f,'-noout','-subject','-nameopt',nameopt)
            trc,tout,_=openssl('x509','-in',f,'-noout','-text')
            if xrc==0 and trc==0:certinfo[sout.strip().removeprefix('subject=')]=tout
        path_signatures=set();path_keys=[]
        for name in path:
            info=certinfo.get(name)
            if not info:return refused
            km=re.search(r'Public Key Algorithm:\s*rsaEncryption',info)
            bits=re.search(r'Public-Key:\s*\((\d+) bit\)',info)
            if not km or not bits or int(bits.group(1))<2048:return refused
            desc='rsaEncryption, '+bits.group(1)+' bits'
            if desc not in path_keys:path_keys.append(desc)
            if name!=path[-1]:
                sig=re.search(r'Signature Algorithm:\s*(\S+)',info)
                if not sig or sig.group(1)!='sha256WithRSAEncryption':return refused
                path_signatures.add(sig.group(1))
        out={'outcome':'established','inventoryDigest':'sha256:'+digest,'requestImprint':request_imprint,
             'tokenImprint':token_imprint,'imprintAlgorithm':'sha256','nonce':nonce,'status':'Granted.',
             'policyOid':oid,'time':time_iso,'trustFileCertificates':1,'rootFingerprint':fingerprint,
             'signer':signer,'path':path,'tokenCertificates':token_count}
        out['algorithms']={'imprint':'sha256','signerDigest':'sha256','tokenSignature':'sha256WithRSAEncryption',
                      'path':{'signatures':', '.join(sorted(path_signatures)),
                              'keys':'; '.join(path_keys)}}
        # Even a valid token cannot establish a request's nonce binding when
        # the request was not supplied (s95); return the third outcome.
        if request_missing:return {'outcome':'not_checked'}
        if 'dayFile' in i and isinstance(i['dayFile'],str):
            inv=parse_inventory(inventory.read_bytes())
            data=(ROOT/i['dayFile']).read_bytes() if (ROOT/i['dayFile']).is_file() else None
            if inv is None or data is None:return refused
            # Identify the exact day file in the inventory by its canonical archive-relative suffix.
            options=[(p,v) for p,v in inv.items() if i['dayFile'].endswith(p)]
            if len(options)!=1:return refused
            p,(ver,h)=options[0]
            out['listed']={'path':p,'versionId':ver,'sha256':h,'dayFileSha256':sha256(data)}
        return out


def main(argv):
    if len(argv)!=2:return 2
    try:
        case=json.loads(Path(argv[1]).read_text(encoding='utf-8'))
        kind=case['kind'];inputs=case['inputs']
        funcs={'bundle':check_bundle,'refusal':check_refusal,'coverage':check_coverage,
               'witness':check_witness,'filename':check_filename}
        out=funcs[kind](inputs)
    except InvalidCallerMap:
        # §6.7: an invalid map is the caller's error. Do not turn it into a
        # profile resolution of 'not-covered' or silently run without a map.
        return 64
    except Exception as e:
        # Keep the runner alive, but flag an actual non-conformance rather than
        # pretending an unimplemented check passes. No user data in stderr.
        out={'notRun':'independent checker encountered an internal error'}
    sys.stdout.write(json.dumps(out,ensure_ascii=True,separators=(',',':'))+'\n')
    return 0

if __name__=='__main__':
    sys.exit(main(sys.argv))
