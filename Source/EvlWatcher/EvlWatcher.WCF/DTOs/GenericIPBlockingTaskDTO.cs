using System.Collections.Generic;

namespace EvlWatcher.WCF.DTO
{
    public class GenericIPBlockingTaskDTO
    {

        /// <summary>
        /// indicates whether the task is active
        /// </summary>
        public bool Active { get; set; }

        /// <summary>
        /// the name of the tasks
        /// </summary>
        public string TaskName { get; set; }

        /// <summary>
        /// the description of the tasks
        /// </summary>
        public string Description { get; set; }

        /// <summary>
        /// the time to lock out the scroundlel
        /// </summary>
        public int LockTime { get; set; }

        /// <summary>
        /// a flag to tell evlwatcher to not resupply already processed events
        /// </summary>
        public bool OnlyNewEvents { get; set; }

        /// <summary>
        /// the time frame for the logs to be inspected
        /// </summary>
        public int EventAge { get; set; }

        /// <summary>
        /// how many violations trigger a temporary ban
        /// </summary>
        public int TriggerCount { get; set; }

        /// <summary>
        /// how many violations trigger a permanent ban
        /// </summary>
        public int PermaBanCount { get; set; }

        /// <summary>
        /// the eventlogs to be scanned, separated by comma
        /// </summary>
        public IList<string> EventPath { get; set; }

        /// <summary>
        /// regex boosters to be applied before the actual regex (for performance)
        /// </summary>
        public IList<string> RegexBoosters { get; set; }

        /// <summary>
        /// event logs from EventPath that do not exist on this machine (filled by the service when reading rules)
        /// </summary>
        public IList<string> MissingEventLogs { get; set; }

        /// <summary>
        /// the regex used to extract an attackers IP address.
        /// </summary>
        public string Regex { get; set; }

        /// <summary>
        /// countries (ISO codes, e.g. "IN") whose addresses get the normal limit; any other known country is banned on its
        /// first attempt (temporarily, without a strike). Empty = no country filter. Null = "not sent" (older console):
        /// the service then keeps the rule's current value.
        /// </summary>
        public IList<string> AllowedCountries { get; set; }

        /// <summary>
        /// when true, addresses that logged in over RDP in the last 24 hours are not counted by this rule.
        /// Null = "not sent" (older console): the service then keeps the rule's current value.
        /// </summary>
        public bool? SkipLoggedInAddresses { get; set; }

        public override bool Equals(object obj)
        {
            return obj is GenericIPBlockingTaskDTO dTO &&
                   TaskName == dTO.TaskName;
        }

        public override string ToString()
        {
            return TaskName;
        }

        public override int GetHashCode()
        {
            return 1575259903 + EqualityComparer<string>.Default.GetHashCode(TaskName);
        }
    }
}
