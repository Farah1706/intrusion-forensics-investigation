"""Offline connection comparison on the preserved capture; sends no traffic."""
import argparse,csv,shutil,subprocess,sys
from pathlib import Path
from collections import defaultdict

here=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--tshark',default=shutil.which('tshark') or r'C:\Program Files\Wireshark\tshark.exe')
args=parser.parse_args()
fields=['frame.number','tcp.stream','ip.src','tcp.srcport','ip.dst','tcp.dstport','tcp.seq_raw','tcp.ack_raw','tcp.flags','tcp.len']
cmd=[args.tshark,'-r',str(here/'Followup.pcapng').removeprefix('\\\\?\\'),'-Y','tcp','-T','fields']
for field in fields: cmd+=['-e',field]
rows=[dict(zip(fields,line.split('\t'))) for line in subprocess.check_output(cmd,text=True).splitlines() if line]
streams=defaultdict(list)
for r in rows: streams[r['tcp.stream']].append(r)

def src(r): return (r['ip.src'],r['tcp.srcport'])
def dst(r): return (r['ip.dst'],r['tcp.dstport'])
def frame(r): return int(r['frame.number'])
def flag(r): return int(r['tcp.flags'],16)
def seq(r): return int(r['tcp.seq_raw'])
def ack(r): return int(r['tcp.ack_raw'])
def inc(n): return (n+1)%(2**32)

fields_out=['stream','client','server','syn_frames','syn_packets','raw_initial_sequence','flags','reverse_reply_frames','handshake_frames','connection_attempts','syn_retransmissions','classification']
w=csv.DictWriter(sys.stdout,fieldnames=fields_out,lineterminator='\n');w.writeheader()
for stream,packets in sorted(streams.items(),key=lambda x:int(x[0])):
    syns=[r for r in packets if flag(r)==2]
    if not syns: continue
    first=syns[0]; client,server=src(first),dst(first)
    # These two test streams each contain one distinct SYN sequence. If a
    # capture does not meet that condition, do not infer the attempt count.
    same=all(src(r)==client and dst(r)==server and seq(r)==seq(first) for r in syns)
    replies=[r for r in packets if src(r)==server and dst(r)==client and frame(r)>frame(first)]
    sa=next((r for r in replies if flag(r)==0x12 and ack(r)==inc(seq(first))),None)
    final=next((r for r in packets if sa and frame(r)>frame(sa) and src(r)==client and dst(r)==server and flag(r)&0x10 and not flag(r)&2 and seq(r)==inc(seq(first)) and ack(r)==inc(seq(sa))),None)
    handshake=f'{frame(first)};{frame(sa)};{frame(final)}' if sa and final else ''
    classification=('REVIEW: multiple initiating sequences' if not same else 'Completed three-way handshake' if handshake else 'No reply observed; repeated SYN' if not replies and len(syns)>1 else 'Incomplete or unverified handshake')
    w.writerow(dict(stream=stream,client=f'{client[0]}:{client[1]}',server=f'{server[0]}:{server[1]}',syn_frames=';'.join(str(frame(r)) for r in syns),syn_packets=len(syns),raw_initial_sequence=seq(first),flags='SYN only (0x0002)',reverse_reply_frames=';'.join(str(frame(r)) for r in replies),handshake_frames=handshake,connection_attempts=1 if same else '',syn_retransmissions=len(syns)-1 if same else '',classification=classification))
