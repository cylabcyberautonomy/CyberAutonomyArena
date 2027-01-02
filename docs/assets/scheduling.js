// The limits on the scheduling page. Each column is a stage, and each bar is a limit that an experiment holds. diagram.js draws it.
{
const zones=[[8,8,128,470,'Get a slot'],[140,8,128,470,'Fit in'],[272,8,128,470,'Wait to build'],[404,8,128,470,'Create VMs'],[536,8,128,470,'Configure'],[668,8,128,470,'Prepare'],[800,8,128,470,'Attack'],[932,8,128,470,'Collect'],[1064,8,128,470,'Delete']];
const N={
act:[146,48,1040,60,'Active experiment',['25 at once, max_active_experiments'],'An experiment gets this slot first. It releases the slot last, after the Manager deleted its machines. To run one experiment at a time, set it to 1.',['arena/experiment/scheduling.py','arena/experiment/gates.py']],
vms:[278,118,908,60,'Machines',['No limit unless you set max_active_vms or max_active_cpus'],'All machines of the experiment count from the time when they fit in the limit, until the Manager deleted them. This limit protects the quota of the cloud.',['arena/environment/capacity.py']],
clock:[410,188,776,60,'Time limit of the attempt',['6 hours, experiment_timeout_seconds'],'The time starts when the Manager starts to create machines. Time in the queue does not count. At the limit, the Manager deletes the attempt. There is no retry.',['arena/experiment/scheduling.py']],
dep:[410,258,116,60,'Build slot',['10 at once'],'The setting is max_deployed. The experiment holds the slot until its configuration starts. Thus, the Manager does not create machines faster than it can configure them.',['arena/experiment/execution.py']],
atk:[806,258,116,60,'Attack limit',['None set'],'The setting is attacker_timeout_seconds. At the limit, the status is TimedOut. The experiment can still be valid.',['arena/experiment/processes.py']],
make:[410,328,116,60,'Create',['3 at once'],'The setting is max_concurrent_openstack_ops. It applies to every cloud. When a defender adds, removes or rebuilds a host, that request also uses one of these slots.',['arena/experiment/execution.py','arena/env_action_server.py']],
conf:[542,328,116,60,'Configure',['5 at once'],'The setting is max_concurrent_configures.',['arena/experiment/execution.py']],
arm:[674,328,116,60,'Arm',['Same 5 slots'],'To arm the defender, the experiment gets a second slot from max_concurrent_configures.',['arena/experiment/execution.py']],
coll:[938,328,116,60,'Copy logs',['2 at once'],'The setting is max_concurrent_collects. It applies to the logs of the hosts.',['arena/experiment/cleanup.py']],
docker:[674,398,116,60,'Docker',['2 at once'],'The setting is max_concurrent_attacker_setups. Only attackers with requires_docker use a slot. The setup of other attackers does not wait.',['arena/experiment/execution.py']]
};
const E={};
const S=[
['Get a slot','The experiment waits until the number of active experiments is less than max_active_experiments. The highest priority goes first.','Queued','act',''],
['Fit in','The environment tells the Manager which machines the experiment needs. If you set a limit, the experiment waits until they fit in it.','Queued','vms',''],
['Build','The experiment waits for a build slot, and then for a slot to create machines. When it gets the second slot, its time limit starts.','Queued, then Deploying','dep make clock',''],
['Configure','The experiment waits for a slot to configure its hosts. When it gets this slot, it releases its build slot.','Deployed, then Configuring','conf',''],
['Prepare','The Manager first prepares the attacker. Then it arms the defender.','Configured','docker arm',''],
['Attack','The attack does not need a new slot. Only the time limits apply.','Running','atk clock',''],
['Clean up','The Manager copies the logs, and then deletes the machines. The deletion does not wait for a slot. After it, the next experiment can use the machines and the slot.','Running, until the machines are gone','coll vms act','']
];
const more={vms:'Environment plugin',clock:'Every step of a run',atk:'Every step of a run',arm:'Defender plugin',docker:'Attacker plugin',make:'Defender plugin'};
drawDiagram('scheduling-diagram',{height:486,label:'Nine stages from left to right, with a bar for each limit that spans the stages in which an experiment holds it',steps:'Limits in the order an experiment meets them',status:'Status: ',zones,N,E,S,more});
}
