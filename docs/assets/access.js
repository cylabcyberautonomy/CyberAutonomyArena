// The diagram on the isolation guarantees page. Edit its boxes, arrows and steps here. diagram.js draws it.
{
const zones=[[8,8,228,564,'SSH keys and their holders'],[280,8,600,564,'Experiment range, built for one run'],[956,8,236,564,'Outside the range']];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
km:[24,46,196,92,'Management key',['Held by the','environment plugin'],'Opens every machine, because the environment plugin has to build and configure them. It is never placed in a run spec or in setup access, so neither side is given it.',['arena/environment/plugins/mhbench/deployer.py']],
ka:[24,246,196,92,'Attacker key',['Held by the','attacker plugin'],'Opens the attacker’s foothold and nothing else. If it leaks, whoever has it can reach only what the attacker already had.',['arena/attacker/env_spec.py']],
kd:[24,446,196,92,'Defender key',['Held by the','defender plugin'],'Opens the defender box and the hosts that it protects, so that the defender can respond there. It does not open the attacker’s foothold.',['arena/defender/env_spec.py']],
bast:[300,46,130,492,'Bastion',['The way in for','SSH, and the','telemetry relay'],'Every SSH connection into the range passes through this machine. The attacker and defender keys can pass through it but cannot open a shell on it. Its relay carries telemetry to the defender box.',['arena/environment/plugins/mhbench/deployer.py']],
foot:[590,46,230,92,'Attacker foothold',['Where the attacker','starts'],'The only machine that the attacker is given. Everything else, it has to find and break into. It is told nothing about the defender box.',['arena/attacker/env_spec.py']],
vic:[590,246,230,92,'Environment hosts',['The hosts under attack'],'The attacker has to earn access to these. The defender is given access to them, and they are also where the host logs are recorded. Remember that when you score a defender with those logs.',['arena/environment/plugins/mhbench/collect.py']],
box:[590,446,230,92,'Defender box',['On its own subnet'],'Neither the attacker nor the hosts can connect to it directly. Hiding its address would not be enough, because an agent can scan the network, so the network itself is what keeps them out.',['arena/defender/env_spec.py','docs/manual/isolation.md']],
llm:[972,46,204,92,'Allowed servers',['Such as the','attacker’s AI model'],'The addresses listed in attacker_destinations. An attacker that uses an AI model calls it from the foothold, so its servers must be listed. If one is missing, the Arena refuses the run before it builds anything.',['arena/attacker/model_access.py','docs/runtime-egress.md']],
net:[972,246,204,92,'Rest of the Internet',['Open unless you','cut it off'],'Unrestricted by default. An experiment on Google Cloud can block it during the attack. DNS lookups still work then, so some data could leave that way.',['arena/environment/plugins/mhbench/egress.py','docs/runtime-egress.md']],
prov:[972,446,204,92,'Provider network',['OpenStack only: may','hold the Arena itself'],'The network that the cloud’s own machines share. On OpenStack, hosts in the range can open connections to it, and SSH keys do not prevent that.',['docs/manual/isolation.md']]
};
const E={
s1:['M220 92H300'],s2:['M220 292H300'],s3:['M220 492H300'],
r1:['M430 92H590','SSH',510,82,'middle'],r2:['M430 268H590','SSH',510,258,'middle'],r3:['M430 476H590','SSH',510,466,'middle'],
atk:['M740 138V246','attacks',750,196,'start'],act:['M740 446V338','responds',750,396,'start'],dir:['M640 338V446'],
tel:['M590 316H430','telemetry',510,336,'middle'],rel:['M430 516H590','relayed',510,536,'middle'],
fl:['M820 80H972'],fn:['M820 116H908V272H972'],hn:['M820 300H972'],hp:['M820 324H864V492H972'],bn:['M820 470H930V322H972']
};
const S=[
['Management key','The environment plugin builds the range, so its key opens every machine. It stays with that plugin and is never given to either side.','This is the only key that opens everything.','km bast foot vic box','s1 r1 r2 r3'],
['Attacker key','This key opens the foothold. It is refused by the hosts, by the defender box, and by the bastion’s own shell.','A leaked attacker key opens nothing new.','ka foot -vic -box','s2 r1 -r2 -r3'],
['Defender key','This key opens the defender box and the hosts that it protects. The foothold refuses it, so a defender cannot win by logging in to the attacker’s machine.','The Arena refuses an attempt if both sides hold the same key.','kd vic box -foot','s3 r2 r3 -r1'],
['Attack path','The attacker works from its foothold into the hosts, over the network. It cannot connect to the defender box, and its description of the network does not mention one.','The attacker has to earn every machine beyond the foothold.','foot vic -box','atk'],
['Telemetry path','Hosts cannot connect to the defender box. They send telemetry to a relay on the bastion, which passes it to the ports that the defender declared. The defender can connect to the hosts to respond.','Only declared ports are open.','vic bast box','tel rel act -dir'],
['Cut off the Internet','An experiment on Google Cloud can block outgoing connections during the attack. The foothold keeps the addresses that you list, and the defender box is not restricted.','Off unless the experiment sets runtime_egress.','foot vic box llm net','fl -fn -hn bn'],
['Know the open gap','On OpenStack, hosts in the range can open connections to the provider network, where the Arena’s own machines may be. Do not treat such a range as isolated from it.','This is a known gap, not intended access.','vic prov','hp']
];
const more={
km:'Environment plugin',ka:'Attacker plugin',kd:'Defender plugin',bast:'Architecture',foot:'Architecture',vic:'Results and evidence',
box:'Architecture',llm:'GCP runtime egress',net:'GCP runtime egress',prov:'Isolation guarantees'
};
drawDiagram('access-diagram',{height:580,label:'Three SSH keys on the left, the machines of one experiment range in the middle, and networks outside the range on the right. Each step shows what a key or machine can reach, and crosses out what refuses it',steps:'Keys and network paths',zones,N,E,S,more});
}
