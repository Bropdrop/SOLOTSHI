"""Optional candidate discovery in archived Debian releases. Bylines are leads for review."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
import argparse
from collections import defaultdict
import gzip
import json
from pathlib import Path
import re
import subprocess
import tarfile

BASE = "https://archive.debian.org/debian/"
ROOT = Path(__file__).resolve().parents[1]
EARLY = {"devel","libs","admin","net","x11","utils","editors","sound","graphics","games","math","science","text","mail","comm","otherosfs","web","misc","hamradio"}
LATE = re.compile(r"lib(?:qt|wx|gtkmm|sigc\+\+|boost|fltk|fox|stlport|cln|xerces-c|qwt|gconfmm|glademm|tqt|kde)|(?:cmake|qt[34]-|g\+\+|kdelibs|kdebase)")
BYLINE = re.compile(r"copyright|\(c\)|written by|\bauthor(?:s|ed)?\b", re.I)
NAME = re.compile(r"\b[A-Z][a-zÀ-ÿ'-]+\s+(?:(?:[A-Z]\.|de|van|von)\s+)?[A-Z][a-zÀ-ÿ'-]+\b")
FALSE = re.compile(r"Boston|Free Software|Silicon Graphics|Red Hat|Open Source|All Rights|License|Public|Copyright|Foundation|Software|Project|University|General|Comput|System|Microsoft|Laborator|All rights|National|Company|Street|Franklin|Temple Place|Written|Author|Debian GNU|The Regents|The Internet|The X|America|The Apache|Digital Equipment",re.I)


def download(url):
    return subprocess.check_output(["curl","-fsSL","--max-time","70","--retry","1",url],stderr=subprocess.DEVNULL)


def catalog(suite, cache):
    p=cache/(suite+".gz")
    url=BASE+"dists/"+suite+"/main/source/Sources.gz"
    if not p.is_file(): p.write_bytes(download(url))
    jobs=[]
    for block in gzip.decompress(p.read_bytes()).decode("latin1").split("\n\n"):
        fields=dict(re.findall(r"^([\w-]+): (.+)$",block,re.M))
        package=fields.get("Package","")
        found=re.search(r"^ [0-9a-f]{32} (\d+) (\S+\.orig\.tar\.(?:gz|bz2|xz))$",block,re.M)
        if not found: continue
        size,filename=found.groups()
        if suite=="potato":
            if fields.get("Section","") not in EARLY or int(size)>2_000_000: continue
        elif not LATE.search(fields.get("Build-Depends","")) or int(size)>5_000_000: continue
        jobs.append((suite,package,BASE+fields["Directory"]+"/"+filename,int(size)))
    order=lambda item:sha256(("fore002-cover/"+item[1]).encode()).digest()
    return sorted(jobs,key=order)[:(1250 if suite=="potato" else 650)], {"url":url,"sha256":sha256(p.read_bytes()).hexdigest()}


def scan(job, cache):
    era,pkg,url,size=job
    base=cache/era; base.mkdir(exist_ok=True)
    result=base/(pkg+".json")
    if result.exists():return json.loads(result.read_text())
    rec={"suite":era,"package":pkg,"url":url}
    try:
        data=download(url)
        if len(data)!=size: raise ValueError("download length disagrees with Debian Sources")
        rec["sha256"]=sha256(data).hexdigest()
        names=defaultdict(list); count=0
        with tarfile.open(fileobj=BytesIO(data),mode="r|*") as ar:
            for m in ar:
                if not m.isfile() or m.size>4_000_000 or not m.name.endswith((".c",) if era=="potato" else (".cpp",".cc",".cxx")):continue
                count+=1
                first=ar.extractfile(m).read(4000).decode("latin1").splitlines()[:45]
                for l in first:
                    if BYLINE.search(l):
                        for n in NAME.findall(l):
                            if not FALSE.search(n) and m.name not in names[n] and len(names[n])<5:
                                names[n].append(m.name)
        rec.update(method="file-header discovery", source_members=count, names=names)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as ex:
        rec["error"]=type(ex).__name__
    result.write_text(json.dumps(rec,sort_keys=True))
    return rec


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cache",type=Path,default=ROOT/".cache/forensic002/discovery")
    p.add_argument("--workers",type=int,default=6)
    a=p.parse_args();a.cache.mkdir(parents=True,exist_ok=True)
    data=[]; indices={}
    for era in ("potato","lenny"):
        jobs,indices[era]=catalog(era,a.cache)
        with ThreadPoolExecutor(max_workers=a.workers) as pool:
            data.extend(pool.map(lambda job:scan(job,a.cache),jobs))
    users={era:defaultdict(list) for era in indices}
    for row in data:
        for n,paths in row.get("names",{}).items():
            users[row["suite"]][n].append({"package":row["package"],"files":paths})
    leads={n:{k:v[n] for k,v in users.items()} for n in sorted(users["potato"].keys() & users["lenny"].keys())}
    (a.cache/"leads.json").write_text(json.dumps(leads,sort_keys=True,indent=2)+"\n")
    manifest={"source_indices":indices,"scan_definition":"survey_debian.py; candidate generation only",
              "archive_attempts":[{k:v for k,v in row.items() if k not in {"names","method"}} for row in data],
              "cross_period_name_strings":len(leads)}
    (a.cache/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    print(len(data),"download attempts;",len(leads),"cross-release name strings")


if __name__=="__main__":
    main()
