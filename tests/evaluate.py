#!/usr/bin/env python3
"""File-level labelled-PCAP evaluation. This does not infer packet-level ground truth.
Manifest CSV columns: pcap,label ; label is benign or malicious.
"""
import argparse, csv, json, os, shutil, subprocess, tempfile
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--manifest',required=True); p.add_argument('--bin',default='./packetguard2'); p.add_argument('--config',default='config'); p.add_argument('--json-out')
a=p.parse_args(); manifest=Path(a.manifest); binary=str(Path(a.bin).resolve()); config=Path(a.config)
rows=[]
with manifest.open(newline='',encoding='utf-8') as f:
    for row in csv.DictReader(f):
        label=row.get('label','').strip().lower(); capture=(manifest.parent/row.get('pcap','')).resolve()
        if label not in ('benign','malicious'): raise SystemExit(f"invalid label for {row}")
        if not capture.is_file(): raise SystemExit(f"missing PCAP: {capture}")
        rows.append((capture,label))
if not rows: raise SystemExit('manifest contains no captures')
TP=TN=FP=FN=0; per_capture=[]
for capture,label in rows:
    with tempfile.TemporaryDirectory(prefix='packetguard-eval-') as td:
        os.makedirs(Path(td)/'config'); os.makedirs(Path(td)/'logs')
        for f in config.glob('*'):
            if f.is_file(): shutil.copy2(f,Path(td)/'config'/f.name)
        r=subprocess.run([binary,'-r',str(capture),'-x','-n','-q','-d',td],capture_output=True,text=True,timeout=300)
        if r.returncode: raise SystemExit(f"replay failed for {capture}: {r.stderr[-1000:]}")
        alertfile=Path(td)/'logs'/'alerts.jsonl'; alerts=[]
        if alertfile.exists():
            for line in alertfile.read_text(errors='replace').splitlines():
                try: alerts.append(json.loads(line))
                except json.JSONDecodeError: pass
        detected=bool(alerts)
        if label=='malicious' and detected: TP+=1
        elif label=='malicious': FN+=1
        elif detected: FP+=1
        else: TN+=1
        per_capture.append({'pcap':str(capture),'label':label,'detected':detected,'alert_count':len(alerts)})
        print(f"{'DETECTED' if detected else 'NO ALERT':10} {label:9} {capture.name:40} alerts={len(alerts)}")
total=TP+TN+FP+FN
fpr=FP/(FP+TN) if FP+TN else float('nan'); tpr=TP/(TP+FN) if TP+FN else float('nan'); precision=TP/(TP+FP) if TP+FP else float('nan')
print('\nFILE-LEVEL RESULTS (not packet/event-level):')
print(f'captures={total} TP={TP} TN={TN} FP={FP} FN={FN}')
print(f'false-positive-rate={fpr:.4f} true-positive-rate={tpr:.4f} precision={precision:.4f}')
if not (FP+TN and TP+FN): print('WARNING: include both benign and malicious labelled captures for meaningful rates.')

if a.json_out:
    report={'unit':'capture','scope':'file-level; any alert counts as detected','captures':total,'TP':TP,'TN':TN,'FP':FP,'FN':FN,'false_positive_rate':fpr,'true_positive_rate':tpr,'precision':precision,'per_capture':per_capture}
    Path(a.json_out).write_text(json.dumps(report,indent=2,allow_nan=False if not any(x!=x for x in (fpr,tpr,precision)) else True)+'\n',encoding='utf-8')
    print(f'JSON report: {a.json_out}')
