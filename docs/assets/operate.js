// The diagram on the Operate page: what each event deletes. A crossed-out box is gone or stopped. diagram.js draws it.
{
const zones=[[8,8,300,320,'Your computer'],[392,8,300,320,'Orchestration VM'],[776,8,416,320,'Cloud']];
const N={
mgr:[24,54,268,100,'Manager',['Starts, watches and deletes','experiments'],'The program that you start. It keeps a list of its experiments in registry_path, so that it can delete their networks after a restart.',['arena/main.py','arena/experiment/manager.py','arena/experiment/registry.py']],
res:[24,206,268,100,'Results',['The output folder'],'The logs and results of every experiment. None of these events deletes this folder. An experiment that you stop before its end has logs, but no experiment_result.json.',['output/<experiment_name>/']],
vm:[408,54,268,100,'Environment plugin',['Runs here, with your','cloud credentials'],'The Manager sends each request to this VM through SSH. Two watchers also run here. One deletes the VM when nobody uses it. The other deletes networks that are too old. They work when the Manager is off.',['arena/environment/remote.py','arena/idle_vm.py','arena/range_limit.py']],
net:[792,54,384,100,'Network with teardown: true',['The default. The Arena deletes it','when the experiment ends'],'The machines and the network of one experiment.',['arena/experiment/cleanup.py']],
kept:[792,206,384,100,'Network with teardown: false',['Stays after the experiment.','You must delete it'],'It costs money until you delete the experiment or tear down the Manager. The time limit for old networks does not apply to it.',['arena/experiment/cleanup.py']]
};
const E={
ssh:['M292 104H408','SSH',350,94,'middle'],
del:['M676 104H792','deletes',734,94,'middle'],
delk:['M676 130H734V256H792']
};
const S=[
['Start','The Manager prepares the VM. Then it deletes the networks that an earlier Manager left in its list. It does not continue those experiments.','Networks with teardown: false stay.','mgr vm -net','ssh del'],
['Stop','The Manager stops every experiment and deletes its network. Then it ends. If an experiment has teardown: false, its attack stops but its network stays.','The orchestration VM stays.','-mgr vm -net','ssh del'],
['Crash','If the Manager crashes, or if your computer stops, nothing deletes the networks. The agents on them continue to run. Start the Manager again. It then deletes the networks.','If you do not start it again, the time limit for old networks applies.','-mgr',''],
['Delete one','The Manager deletes the network of the experiment that you name, also with teardown: false. Other experiments continue.','The experiment leaves the list.','mgr vm -net -kept','ssh del delk'],
['Tear down all','The Manager deletes every network in its list, and then the orchestration VM. If it cannot delete a network, it keeps the VM.','The Manager still answers, but it accepts no experiments.','mgr -vm -net -kept','ssh del delk'],
['VM is idle','If the VM has no network and nobody uses the VM for two hours, the VM deletes itself. This occurs only if you set orchestration.vm.','Before the next start, create a new VM.','-vm',''],
['Network is old','After 48 hours, the VM deletes the network of an experiment. It does this also when the Manager is off.','Networks with teardown: false have no time limit.','vm -net','del']
];
const more={mgr:'Arena scheduling',res:'Inspect results',vm:'Environment plugin'};
drawDiagram('operate-diagram',{height:336,label:'The Manager and the results on your computer, the environment plugin on the orchestration VM, and two networks in the cloud. Each step crosses out what an event deletes or stops',steps:'Events that delete something',zones,N,E,S,more});
}
