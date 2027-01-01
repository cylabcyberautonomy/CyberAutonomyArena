// The diagram on the isolation guarantees page. Edit its boxes, arrows and steps here. diagram.js draws it.
{
const zones=[[8,8,228,564,'SSH keys and their holders'],[280,8,600,564,'Experiment range, built for one run'],[956,8,236,564,'Outside the range']];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
km:[24,46,196,92,'Management key',['Held by the','environment plugin'],'Opens every machine, because the environment plugin must create and configure them. No run spec and no setup access contains this key. Thus, no side receives it.',['arena/environment/plugins/mhbench/deployer.py']],
ka:[24,246,196,92,'Attacker key',['Held by the','attacker plugin'],'Opens the foothold and nothing else. If a person finds this key, that person can reach only what the attacker could already reach.',['arena/attacker/env_spec.py']],
kd:[24,446,196,92,'Defender key',['Held by the','defender plugin'],'Opens the defender box and the hosts that it protects, so that the defender can respond there. It does not open the attacker’s foothold.',['arena/defender/env_spec.py']],
bast:[300,46,130,492,'Bastion',['The way in for','SSH, and the','telemetry relay'],'Every SSH connection to the network goes through this machine. The attacker and defender keys can go through it, but they cannot open a shell on it. Its relay sends telemetry to the defender box.',['arena/environment/plugins/mhbench/deployer.py']],
foot:[590,46,230,92,'Attacker foothold',['Where the attacker','starts'],'The only machine to which the attacker receives access. The attacker must find and attack all other machines. It receives no information about the defender box.',['arena/attacker/env_spec.py']],
vic:[590,246,230,92,'Environment hosts',['The hosts under attack'],'The attacker must get access to these machines itself. The defender receives access to them, and they also contain the host logs. Remember this when you use those logs to score a defender.',['arena/environment/plugins/mhbench/collect.py']],
box:[590,446,230,92,'Defender box',['On its own subnet'],'The attacker and the hosts cannot connect to this machine directly, because the network blocks them. A secret address is not sufficient, because an agent can scan the network.',['arena/defender/env_spec.py','docs/manual/isolation.md']],
llm:[972,46,204,92,'Allowed servers',['Such as the','attacker’s AI model'],'The addresses listed in attacker_destinations. An attacker calls its AI model from the foothold, so the list must contain the servers of that model. If a server is not in the list, the Arena refuses the experiment before it creates machines.',['arena/attacker/model_access.py','docs/runtime-egress.md']],
net:[972,246,204,92,'Rest of the Internet',['Open unless you','block it'],'Open by default. On Google Cloud, an experiment can block it during the attack. DNS continues to work, so some data could leave through DNS.',['arena/environment/plugins/mhbench/egress.py','docs/runtime-egress.md']],
prov:[972,446,204,92,'Provider network',['OpenStack only: may','hold the Arena itself'],'The network that the machines of the cloud share. On OpenStack, hosts can open connections to it. SSH keys do not prevent this.',['docs/manual/isolation.md']]
};
const E={
s1:['M220 92H300'],s2:['M220 292H300'],s3:['M220 492H300'],
r1:['M430 92H590','SSH',510,82,'middle'],r2:['M430 268H590','SSH',510,258,'middle'],r3:['M430 476H590','SSH',510,466,'middle'],
atk:['M740 138V246','attacks',750,196,'start'],act:['M740 446V338','responds',750,396,'start'],dir:['M640 338V446'],
tel:['M590 316H430','telemetry',510,336,'middle'],rel:['M430 516H590','relayed',510,536,'middle'],
fl:['M820 80H972'],fn:['M820 116H908V272H972'],hn:['M820 300H972'],hp:['M820 324H864V492H972'],bn:['M820 470H930V322H972']
};
const S=[
['Management key','The environment plugin creates the network, so its key opens every machine. Only that plugin holds the key. No side receives it.','This is the only key that opens everything.','km bast foot vic box','s1 r1 r2 r3'],
['Attacker key','This key opens the foothold. The hosts, the defender box and the shell of the bastion refuse it.','A person who finds this key cannot reach more than the attacker.','ka foot -vic -box','s2 r1 -r2 -r3'],
['Defender key','This key opens the defender box and the hosts that it protects. The foothold refuses it. Thus, a defender cannot stop the attack from the machine of the attacker.','If the two sides hold the same key, the attempt fails.','kd vic box -foot','s3 r2 r3 -r1'],
['Attack path','The attacker attacks the hosts from its foothold, through the network. It cannot connect to the defender box. Its description of the network does not contain that box.','The attacker must get access to each host itself.','foot vic -box','atk'],
['Telemetry path','Hosts cannot connect to the defender box. They send telemetry to a relay on the bastion. The relay sends it to the ports that the defender declared. The defender can connect to the hosts to respond.','Only declared ports are open.','vic bast box','tel rel act -dir'],
['Block the Internet','On Google Cloud, an experiment can block outgoing connections during the attack. The foothold can still reach the addresses that you list. The defender box can still reach all addresses.','Off unless the experiment sets runtime_egress.','foot vic box llm net','fl -fn -hn bn'],
['Known gap','On OpenStack, hosts can open connections to the provider network. The machines of the Arena may be in that network. Do not assume that the experiment is isolated from it.','This is a known gap, not intended access.','vic prov','hp']
];
const more={
km:'Environment plugin',ka:'Attacker plugin',kd:'Defender plugin',bast:'Architecture',foot:'Architecture',vic:'Results and evidence',
box:'Architecture',llm:'GCP runtime egress',net:'GCP runtime egress',prov:'Isolation guarantees'
};
drawDiagram('access-diagram',{height:580,label:'Three SSH keys on the left, the machines of one experiment range in the middle, and networks outside the range on the right. Each step shows what a key or machine can reach, and crosses out what refuses it',steps:'Keys and network paths',zones,N,E,S,more});
}
