// The interactive diagram on the system map page. Edit its boxes, arrows and stages here.
{
const root=document.getElementById('arena-map');
if(root){
root.innerHTML=`
<div class="sm-steps" role="group" aria-label="Experiment stages"></div>
<div class="sm-now"><div aria-live="polite"><strong class="sm-title"></strong><p class="sm-text"></p><small class="sm-status"></small></div>
<div class="sm-nav"><button type="button" data-move="-1">Previous</button><button type="button" data-move="1">Next</button></div></div>
<div class="sm-scroll" tabindex="0" role="region" aria-label="Diagram, scrolls sideways on small screens"><svg viewBox="8 0 1184 716" role="group" aria-label="Clients submit to the arena manager, which drives the environment plugin on the orchestration VM and the attacker and defender plugins inside the experiment range">
<defs><marker id="sm-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="11" markerHeight="11" markerUnits="userSpaceOnUse" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="context-stroke" stroke="none"/></marker></defs>
<g class="sm-zones"></g><g class="sm-edges"></g><g class="sm-nodes"></g></svg></div>
<div class="sm-detail" aria-live="polite"><strong>Details</strong><p>Select any box above to see what it does and where its code lives.</p></div>`;
const $=name=>root.querySelector('.sm-'+name);
const zones=[[8,8,184,206,'Ways in'],[240,8,290,700,'Arena Manager (laptop)'],[604,8,588,700,'Cloud (OpenStack or GCP)'],[620,46,290,132,'Orchestration VM','z2'],[620,230,556,462,'Experiment range, one per run','z2',116]];
// id:[x,y,w,h,title,subtitle lines,description,code paths]
const N={
dash:[24,46,152,68,'Dashboard',['Browser forms'],'A thin web UI. It reads the live experiment registry, builds its submit form from each plugin’s ui_schema(), and forwards submissions to the API with the gcloud login of the person running it.',['dashboard/server.py','arena/ui_schema.py']],
mcp:[24,130,152,68,'MCP server',['For AI assistants'],'Lets an assistant list plugins, plan a matrix of experiments, submit specs or experiment YAML files, monitor and cancel. It submits with your gcloud login. It is an HTTP client of the manager, so closing it leaves experiments running.',['arena/mcp_server/']],
api:[258,46,254,60,'API routes',['Validate, submit, cancel'],'FastAPI endpoints for experiments, plugin discovery and manager teardown. Submitting needs a verified gcloud login, so a plain curl or script request is refused. Validating needs no login. Routes hold no experiment state; they call the manager.',['arena/main.py','arena/api/','arena/submitter.py']],
comp:[258,128,254,60,'Composition',['YAML into a full config'],'Uses Hydra to combine the experiment YAML with each plugin’s selected config and overrides. It never opens a VM connection.',['arena/composition.py','arena/plugin_config.py']],
mgr:[258,210,254,60,'Experiment manager',['Manages experiment queue'],'Keeps submitted experiments in a queue and starts one when the limits on active runs, VMs and CPUs leave room. Higher priority goes first. It snapshots inputs at submission, so later file edits do not affect queued runs.',['arena/experiment/manager.py','arena/experiment/scheduling.py','arena/experiment/gates.py','arena/environment/capacity.py']],
exec:[258,340,254,88,'Execution driver',['Orchestrates plugin execution','for running experiments'],'The steps are always the same: build the range, configure it, prepare the attacker, prepare the defender, run the experiment. At each step it calls a method that every plugin of that type has, such as setup() or start(), so it works the same whichever plugins you pick. Read this file first to understand the arena. It ships a worker to each VM over SSH, and plugin code runs there.',['arena/experiment/execution.py','arena/remote.py','arena/remote_agents.py','arena/remote_worker.py']],
clean:[258,472,254,60,'Cleanup and retry',['Collect, tear down, retry'],'Collects logs, then reclaims the range. A failed run is archived and retried, three times by default, but only if its teardown succeeded.',['arena/experiment/cleanup.py']],
reg:[258,554,254,60,'Registry and output',['State, logs, results'],'The registry file holds the state of every experiment. Each run writes its configs, logs and experiment_result.json to its own output folder.',['arena/experiment/registry.py','arena/experiment/results.py','output/<experiment_name>/']],
act:[258,636,254,60,'Environment actions',['Checks defender requests'],'A running defender can ask for a host to be added, removed or rebuilt. The laptop checks that the request comes from this run’s defender and that the attack is still going. The environment plugin on the orchestration VM then makes the change, because only it holds the cloud credentials.',['arena/env_action_server.py','arena/environment/env_requests.py']],
env:[636,84,258,80,'Environment plugin',['MHBench: builds networks,','issues keys, writes specs'],'Runs on the orchestration VM, a Linux VM in the cloud that holds the cloud credentials. The laptop reaches it over SSH. It reports the size of the network, builds and configures it, issues the scoped keys, and tears it down.',['arena/environment/plugins/base.py','arena/environment/plugins/mhbench/','arena/environment/remote.py']],
cloud:[970,84,190,80,'Cloud API',['Creates the range’s','VMs and networks'],'The OpenStack (default) or GCP interface that creates and deletes each range. The environment plugin calls it. Attackers and defenders never need to know which cloud is in use.',['arena/environment/plugins/mhbench/deployer.py']],
bast:[636,396,160,104,'Bastion',['SSH way in, plus','telemetry relay'],'The management host. The laptop’s SSH connection goes through the orchestration VM, then through the bastion, to the foothold and defender box. Its relay passes telemetry from the environment hosts on to the defender box, because they cannot connect to that box directly.',['arena/environment/plugins/mhbench/deployer.py','docs/security-model.md']],
foot:[880,270,280,76,'Attacker foothold',['Attacker plugin’s full repository','is installed and runs here'],'The one host the attacker starts with. The plugin’s entire repository and its dependencies are installed here, and it attacks the environment hosts from here. The built-in scripted_chain has no outside repository, so only the arena’s own code is copied over.',['arena/attacker/plugins/base.py','arena/attacker/env_spec.py','arena/attacker/plugins/<name>/setup.yaml']],
vic:[880,410,280,84,'Environment Hosts',['The hosts under attack','send sensor events'],'The hosts of the chosen topology, such as the Equifax-style network. Their logs are the ground truth collected at the end of a run.',['arena/environment/plugins/mhbench/collect.py']],
box:[880,560,280,76,'Defender box',['Defender plugin’s full repository','is installed and runs here'],'An isolated host, hidden from the attacker. The environment builds it only when the experiment has a defender, at the size the defender declares. The plugin’s entire repository and its dependencies are installed here. The built-in canary and chain_monitor have no outside repository, so only the arena’s own code is copied over. Most telemetry defenders run their own Elasticsearch here and act on the environment hosts with the defender key.',['arena/defender/plugins/base.py','arena/defender/env_spec.py','arena/defender/plugins/<name>/setup.yaml']]
};
// id:[path,label,x,y,anchor]
const E={
c1:['M176 80H258'],c2:['M176 164H216V90H258'],
q1:['M385 106V128'],q2:['M385 188V210'],q3:['M385 270V340','when there is room',395,310,'start'],
q4:['M385 428V472'],q5:['M385 532V554'],
ee:['M512 380H575V124H636','calls',552,397,'middle'],
os:['M512 356H548V62H620','SSH',568,54,'middle'],
ec:['M894 124H970','calls',940,114,'middle'],
cr:['M1065 164V230','creates',1075,207,'start'],
er:['M765 164V230','configures hosts, adds keys',775,207,'start'],
sb:['M700 178V396','SSH',690,330,'end'],
bf:['M796 420H838V308H880','attacker key',830,340,'end'],
bb:['M796 480H838V590H880','defender key',830,540,'end'],
fv:['M1028 346V410','attacks',1038,383,'start'],
vb:['M880 450H796','sensors',838,442,'middle'],
rb:['M680 500V618H880','sensor events',690,610,'start'],
bv:['M1028 560V494','deploy defenses',1038,532,'start'],
ba:['M930 636V674H512','add, remove or rebuild a host',726,666,'middle'],
ae:['M512 650H590V144H636','asks',583,560,'end']
};
const S=[
['Submit','You name an environment, an attacker and optionally a defender, through the dashboard or the MCP server. The arena checks your gcloud login, composes and validates the full config, saves a snapshot, and queues the run.','Queued','dash mcp api comp mgr reg','c1 c2 q1 q2'],
['Wait for room','The environment plugin reports how many VMs the network needs. The run waits until the VM and CPU limits allow it, highest priority first.','Queued','mgr exec env','q3 ee'],
['Build the range','provision() creates the environment hosts, the foothold, the bastion and, when there is a defender, its isolated box at the size it declares.','Deploying, then Deployed','exec env cloud','ee ec cr'],
['Configure hosts','configure() sets up the hosts and issues one key for the attacker and another for the defender. Host logs are rotated so the run starts clean.','Configuring, then Configured','exec env bast foot vic box','ee er'],
['Prepare attacker','The attacker plugin’s entire repository is installed on the foothold, at the commit pinned in its setup.yaml, along with its dependencies. setup() then runs there and returns once the attacker is ready. A C2-based attacker waits for its first agent to check in. The attack does not start yet.','Configured','exec bast foot','os sb bf'],
['Prepare defender','The defender plugin’s entire repository is installed on the defender box, at the commit pinned in its setup.yaml, along with its dependencies. setup() then runs there and returns only once the defender is ready. If any of this fails, the run fails, so an undefended run is never reported as defended. Skipped when there is no defender.','Configured','exec bast box env','os sb bb ee'],
['Run the experiment','Both plugins are already on their boxes. The attacker works from its foothold while the defender watches sensor events and responds. The laptop only sends the start signal, follows progress over SSH, and passes any defender request to change a host on to the environment plugin. The experiment ends when the attacker exits or hits its time limit.','Running','foot vic box bast act env','fv vb rb bv ba ae'],
['Collect logs','The arena stops both plugins, then copies host, attacker and defender logs to the output folder while the VMs still exist.','Running until teardown ends','exec clean reg env bast foot vic box','q4 q5 os sb bf bb'],
['Tear down','teardown() deletes the VMs and networks, unless the run asked to keep them. Teardowns skip the provisioning queue so capacity frees up at once.','Finished, Error, TimedOut, ExperimentTimedOut or Blocked','clean reg env cloud','q5 ec cr']
];
// scripts/build_system_map.py fills this in from the plugin classes: {role: [[name, description], ...]}
const PLUGINS=/*PLUGINS*/{};

const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;');
$('zones').innerHTML=zones.map(([x,y,w,h,t,c='z',i=16])=>`<rect class="${c}" x="${x}" y="${y}" width="${w}" height="${h}"/><text class="zt" x="${x+i}" y="${y+25}">${t}</text>`).join('');
$('edges').innerHTML=Object.entries(E).map(([k,[d,t,x,y,a]])=>`<g class="e" data-id="${k}"><path d="${d}" marker-end="url(#sm-arrow)"/>${t?`<text x="${x}" y="${y}" text-anchor="${a}">${t}</text>`:''}</g>`).join('');
$('nodes').innerHTML=Object.entries(N).map(([k,[x,y,w,h,t,l]])=>`<g class="n" data-id="${k}" tabindex="0" role="button" aria-label="${t}"><rect x="${x}" y="${y}" width="${w}" height="${h}"/><text class="t" x="${x+12}" y="${y+25}">${t}</text>${l.map((s,i)=>`<text x="${x+12}" y="${y+47+i*20}">${s}</text>`).join('')}</g>`).join('');
$('steps').innerHTML=S.map((s,i)=>`<button type="button" data-i="${i}">${i+1}. ${s[0]}</button>`).join('');
let current=0;
const show=(i,move)=>{
  current=(i+S.length)%S.length;
  const [title,text,status,nodes,edges]=S[current],on=nodes.split(' '),lit=edges.split(' ');
  for(const b of $('steps').children)b.setAttribute('aria-pressed',+b.dataset.i===current);
  $('title').textContent=title;$('text').textContent=text;$('status').textContent='Experiment status in the dashboard: '+status;
  for(const g of $('nodes').children)g.classList.toggle('on',on.includes(g.dataset.id));
  for(const g of $('edges').children)g.classList.toggle('on',lit.includes(g.dataset.id));
  const wrap=$('scroll'),scale=root.querySelector('svg').clientWidth/1184;
  if(move&&wrap.scrollWidth>wrap.clientWidth){const xs=on.map(k=>N[k][0]+N[k][2]/2);wrap.scrollLeft=(Math.min(...xs)+Math.max(...xs))/2*scale-wrap.clientWidth/2}
};
const pick=k=>{
  for(const g of $('nodes').children)g.classList.toggle('sel',g.dataset.id===k);
  const [,,,,title,,text,paths]=N[k];
  $('detail').innerHTML=`<strong>${title}</strong><p>${text}</p><div>${paths.map(p=>`<code>${esc(p)}</code>`).join('')}</div>`;
};
$('steps').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(+b.dataset.i,true)});
$('nav').addEventListener('click',e=>{const b=e.target.closest('button');if(b)show(current+ +b.dataset.move,true)});
const nodeOf=e=>e.target.closest('.n')?.dataset.id;
$('nodes').addEventListener('click',e=>{const k=nodeOf(e);if(k)pick(k)});
$('nodes').addEventListener('keydown',e=>{const k=nodeOf(e);if(k&&(e.key==='Enter'||e.key===' ')){e.preventDefault();pick(k)}});
show(6);
}
}
