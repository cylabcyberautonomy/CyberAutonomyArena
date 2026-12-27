// The timeline on the page about how a run works. Time goes from left to right. diagram.js draws it.
{
const zones=[[8,8,1184,132,'Orchestration VM: environment plugin'],[8,152,1184,132,'Attacker VM: attacker plugin'],[8,296,1184,132,'Defender VM: defender plugin']];
const N={
size:[20,44,180,80,'Report size',['Then wait in the queue','until the VMs fit'],'The Arena starts the run when its VMs fit within your limits.',['arena/environment/capacity.py']],
build:[216,44,180,80,'Build',['Create the VMs, the','network and the keys'],'The attacker and defender VMs do not exist until this is done.',['arena/environment/plugins/base.py']],
ai:[412,188,180,80,'Install',['Download the tool','and set it up'],'Downloads the attacker’s repository and gets it ready. Nothing is attacked yet.',['arena/attacker/plugins/base.py']],
di:[608,332,128,80,'Install',['Download and','set up'],'Downloads the defender’s repository and waits until the defense is really in place. If this fails, the attempt fails.',['arena/defender/plugins/base.py']],
atk:[804,188,180,80,'Attack',['Until it finishes or','reaches the time limit'],'Starts only once the defender is running.',['arena/attacker/plugins/base.py']],
dfd:[748,332,236,80,'Defend',['Starts before the attack','and lasts until it is over'],'If the defender stops early, the Arena stops the attack and the attempt fails.',['arena/defender/plugins/base.py']],
al:[1000,188,180,80,'Save logs',['Copied to your','computer'],'The attacker’s own account of what it did.',['output/<experiment_name>/attacker/']],
dl:[1000,332,180,80,'Save logs',['Copied to your','computer'],'The defender’s own account of what it saw and did.',['output/<experiment_name>/defender/']],
end:[1000,44,180,80,'Save logs, delete',['Host logs first, then','every VM of this run'],'The orchestration VM stays for your next run.',['arena/experiment/cleanup.py']]
};
const E={
a:['M200 84H216'],b:['M306 124V228H412'],c:['M502 268V372H608'],d:['M736 372H748'],e:['M776 332V228H804','defender first',768,222,'end'],
f:['M984 228H1000'],g:['M984 372H1000'],h:['M1090 188V124']
};
const S=[
['Wait','The environment plugin reports how big the network is. The run waits until there is room for it.','Queued','size',''],
['Build','The environment plugin creates the network.','Deploying, Deployed, then Configuring','build','a'],
['Install attacker','The attacker is installed on its new VM, and then waits.','Configured','ai','b'],
['Install defender','The defender is installed on its new VM. A run without a defender skips this.','Configured','di','c'],
['Attack','The defender is already running when the attack starts, and both run until the attack is over.','Running','atk dfd','d e'],
['Collect and delete','All logs are copied before any VM is deleted.','Running, then Finished, TimedOut, Blocked or Error','al dl end','f g h']
];
const more={size:'3. Schedule and monitor',build:'Environment contract',ai:'Attacker contract',di:'Defender contract',end:'Inspect results'};
drawDiagram('guide-run',{height:436,label:'A timeline with one row for each VM. The environment plugin builds the network, the attacker is installed, the defender is installed and starts, the attack runs while the defender runs, and then logs are saved and the VMs deleted',steps:'Stages of a run',status:'Status: ',zones,N,E,S,more});
}
