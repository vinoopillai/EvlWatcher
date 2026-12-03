using EvlWatcher.Config;
using EvlWatcher.Converter;
using EvlWatcher.DTOs;
using EvlWatcher.Logging;
using EvlWatcher.SystemAPI;
using EvlWatcher.Tasks;
using EvlWatcher.WCF;
using EvlWatcher.WCF.DTO;
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Net;
using System.Security.Principal;
using System.ServiceModel;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Threading;
using System.Diagnostics;

namespace EvlWatcher
{
    [ServiceBehavior(ConcurrencyMode = ConcurrencyMode.Single, InstanceContextMode = InstanceContextMode.Single)]
    public class EvlWatcher : ServiceBase, IEvlWatcherService
    {
        #region private members

        /// <summary>
        /// this thread does the actual log scanning
        /// </summary>
        private Thread _workerThread;
        private bool _disposed = false;

        private readonly FirewallAPI _firewallApi = new FirewallAPI();

        private readonly ILogger _logger;
        private readonly IPersistentServiceConfiguration _serviceconfiguration;
        private readonly IGenericTaskFactory _genericTaskFactory;

        /// <summary>
        /// this is the servicehost for management apps
        /// </summary>
        private ServiceHost _serviceHost;

        /// <summary>
        /// all loaded tasks
        /// </summary>
        private static readonly List<LogTask> _logTasks = new List<LogTask>();
        private static readonly Dictionary<LogTask, DateTime> _logTasksPerfWarningIssued = new Dictionary<LogTask, DateTime>();


        private static List<IPAddress> _lastPolledTempBans = new List<IPAddress>();
        private static List<IPAddress> _lastBannedIPs = new List<IPAddress>();

        private static readonly object _syncObject = new object();

        private volatile bool _stop = false;
        private volatile bool _reloadRequested = false;

        /// <summary>
        /// wakes the worker thread from its inter-scan wait (stop or reload request); no Thread.Interrupt is used for that
        /// </summary>
        private readonly AutoResetEvent _wakeWorker = new AutoResetEvent(false);

        private bool IsClientAdministrator()
        {
            if( ServiceSecurityContext.Current.WindowsIdentity.IsAuthenticated &&
                new WindowsPrincipal(ServiceSecurityContext.Current.WindowsIdentity).IsInRole(WindowsBuiltInRole.Administrator) )
            {
                return true;
            }

            return false;
        }

        #endregion

        #region public constructor

        public EvlWatcher(ILogger logger, IPersistentServiceConfiguration configuration, IGenericTaskFactory genericTaskFactory)
            : this(logger, configuration, genericTaskFactory, null)
        {
        }

        internal EvlWatcher(ILogger logger, IPersistentServiceConfiguration configuration, IGenericTaskFactory genericTaskFactory, Geo.CountryDataService countryData)
        {
            _logger = logger;
            _serviceconfiguration = configuration;
            _genericTaskFactory = genericTaskFactory;
            _countryData = countryData;
        }

        /// <summary>Country data for rules with allowed countries; null when not wired (tests).</summary>
        private readonly Geo.CountryDataService _countryData;
        private bool? _appliedCountryAutoUpdate;

        #endregion

        #region public operations

        public GlobalConfigDTO GetGlobalConfig()
        {
            EnsureClientPrivileges();

            return new GlobalConfigDTO()
            {
                ConsoleBackLog = _serviceconfiguration.ConsoleBackLog,
                EventLogInterval = _serviceconfiguration.EventLogInterval,
                LogLevel = (SeverityLevelDTO)Enum.Parse(typeof(SeverityLevelDTO), _serviceconfiguration.LogLevel.ToString()),
                GenericTaskConfigurations = SnapshotLogTasks().Where(t => t is GenericIPBlockingTask).Select(t => (GenericIPBlockingTask)t).Select(ipt => new GenericIPBlockingTaskDTO() {
                    Active = ipt.Active,
                    Description = ipt.Description,
                    EventAge = ipt.EventAge,
                    EventPath = ipt.EventPath,
                    LockTime = ipt.LockTime,
                    OnlyNewEvents = ipt.OnlyNew,
                    PermaBanCount = ipt.PermaBanCount,
                    Regex = ipt.Regex.ToString(),
                    RegexBoosters = ipt.Boosters,
                    TaskName = ipt.Name,
                    TriggerCount = ipt.TriggerCount

                }).ToList()

            };
        }
        public bool GetIsRunning()
        {
            EnsureClientPrivileges();

            return true;
        }

        public GenericIPBlockingTaskDTO[] GetRules()
        {
            EnsureClientPrivileges();

            HashSet<string> eventLogs = GetEventLogNames();

            lock (_syncObject)
            {
                return _serviceconfiguration.TaskConfigurations
                    .ToList()
                    .Select(c => RuleMapper.ToDto(c, eventLogs.Contains))
                    .ToArray();
            }
        }

        public void SaveRule(GenericIPBlockingTaskDTO rule, bool isNew)
        {
            EnsureClientPrivileges();

            if (rule == null)
                throw InvalidRuleFault("No rule was supplied.");

            HashSet<string> eventLogs = GetEventLogNames();

            bool wrote = false;
            try
            {
                lock (_syncObject)
                {
                    List<string> existingNames = _serviceconfiguration.TaskConfigurations.ToList().Select(c => c.TaskName).ToList();

                    IList<string> errors = RuleValidator.Validate(rule, isNew, existingNames, eventLogs.Contains);
                    if (errors.Count > 0)
                        throw InvalidRuleFault(string.Join("\n", errors));

                    string name = rule.TaskName.Trim();
                    try
                    {
                        IPersistentTaskConfiguration target;
                        if (isNew)
                        {
                            target = _serviceconfiguration.AddTask(name);
                            wrote = true;
                        }
                        else
                            target = _serviceconfiguration.TaskConfigurations.ToList().First(c => string.Equals((c.TaskName ?? string.Empty).Trim(), name, StringComparison.Ordinal));

                        wrote = true;
                        RuleMapper.Apply(rule, target);
                    }
                    catch (Exception e) when (!(e is FaultException))
                    {
                        _logger.Dump(e, SeverityLevel.Error);
                        if (isNew && wrote)
                        {
                            // do not leave a disabled half-saved rule behind, a retry would say "already exists"
                            try { _serviceconfiguration.RemoveTask(name); }
                            catch (Exception rollbackError) { _logger.Dump(rollbackError, SeverityLevel.Error); }
                        }
                        throw InvalidRuleFault($"Saving the rule failed: {e.Message}. Check config.xml.");
                    }
                    _logger.Dump($"Saved rule \"{name}\" ({(isNew ? "new" : "updated")}), reloading rules", SeverityLevel.Info);
                }
            }
            finally
            {
                if (wrote)
                    RequestReload();
            }
        }

        public CountryDataStatusDTO GetCountryDataStatus()
        {
            EnsureClientPrivileges();

            Geo.CountryDataStatus status = _countryData?.GetStatus() ?? new Geo.CountryDataStatus();
            return new CountryDataStatusDTO
            {
                Loaded = status.Loaded,
                UpdatedUtc = status.UpdatedUtc,
                RangeCount = status.RangeCount,
                LastError = status.LastError,
                Registries = status.Registries.ToArray(),
                AutoUpdate = _serviceconfiguration.CountryDataAutoUpdate
            };
        }

        public void UpdateCountryDataNow()
        {
            EnsureClientPrivileges();

            if (_countryData == null)
                throw InvalidRuleFault("Country data isn't available in this service.");
            _logger.Dump("Country data update requested from the console", SeverityLevel.Info);
            _countryData.UpdateNowAsync();
        }

        public void SetCountryDataAutoUpdate(bool enabled)
        {
            EnsureClientPrivileges();

            lock (_syncObject)
            {
                _serviceconfiguration.CountryDataAutoUpdate = enabled;
                if (_countryData != null)
                {
                    _appliedCountryAutoUpdate = enabled;
                    _countryData.SetAutoUpdate(enabled);
                }
            }
        }

        public void SetRuleActive(string taskName, bool active)
        {
            EnsureClientPrivileges();

            lock (_syncObject)
            {
                string name = (taskName ?? string.Empty).Trim();
                IPersistentTaskConfiguration target = _serviceconfiguration.TaskConfigurations.ToList()
                    .FirstOrDefault(c => string.Equals((c.TaskName ?? string.Empty).Trim(), name, StringComparison.Ordinal));
                if (target == null)
                    throw InvalidRuleFault($"The rule '{name}' does not exist.");

                try
                {
                    target.Active = active;
                }
                catch (Exception e) when (!(e is FaultException))
                {
                    _logger.Dump(e, SeverityLevel.Error);
                    throw InvalidRuleFault($"Turning the rule on or off failed: {e.Message}. Check config.xml.");
                }
                _logger.Dump($"Rule \"{name}\" set {(active ? "active" : "inactive")}, reloading rules", SeverityLevel.Info);
            }

            RequestReload();
        }

        public BannedAddressDTO[] GetPermanentlyBannedIPs()
        {
            EnsureClientPrivileges();

            lock (_syncObject)
            {
                var details = new Dictionary<IPAddress, BanInfo>();
                foreach (BanInfo d in _serviceconfiguration.PermanentBanDetails)
                    details[d.Address] = d;
                var result = new List<BannedAddressDTO>();
                foreach (IPAddress ip in _serviceconfiguration.BlacklistAddresses.ToList())
                    result.Add(BanMapper.ToDto(details.TryGetValue(ip, out BanInfo found) ? found : new BanInfo { Address = ip }));
                return result.ToArray();
            }
        }

        public string[] GetWhiteListEntries()
        {
            EnsureClientPrivileges();

            lock (_syncObject)
                return _serviceconfiguration.WhitelistPatterns.ToArray();
        }

        /// <summary>
        /// WCF
        /// </summary>
        /// <param name="address"></param>
        public void SetPermanentBan(string address)
        {
            EnsureClientPrivileges();

            SetPermanentBanInternal(ManualPermanentBans(new IPAddress[] { IPAddress.Parse(address) }));
        }

        /// <summary>
        /// details for bans requested over WCF: what the rules currently know about the address (starting now, no end), or a manual ban
        /// </summary>
        private List<BanInfo> ManualPermanentBans(IEnumerable<IPAddress> addresses)
        {
            DateTime now = DateTime.Now;
            List<BanInfo> current;
            lock (_syncObject)
            {
                current = BanMapper.Merge(SnapshotLogTasks().OfType<IPBlockingLogTask>().SelectMany(t => t.GetBanDetails()));
            }

            var currentByAddress = current.ToDictionary(b => b.Address);
            var result = new List<BanInfo>();
            //whitelisted addresses are never banned, same as in the rule poll
            foreach (IPAddress address in addresses.Distinct())
            {
                if (IsWhiteListed(address))
                {
                    _logger.Dump($"Not banning {address} permanently: it is whitelisted", SeverityLevel.Info);
                    continue;
                }

                currentByAddress.TryGetValue(address, out BanInfo known);
                if (known == null)
                {
                    result.Add(BanMapper.ManualBan(address, now));
                }
                else
                {
                    known.BannedAt = now;
                    known.Until = null;
                    result.Add(known);
                }
            }
            return result;
        }

        public void ClearPermanentBan(string address)
        {
            EnsureClientPrivileges();

            _serviceconfiguration.RemoveBlackListAddress(IPAddress.Parse(address));

            PushBanList();
        }

        public void AddWhiteListEntry(string filter)
        {
            EnsureClientPrivileges();

            _serviceconfiguration.AddWhiteListPattern(filter);

            PushBanList();
        }

        public void RemoveWhiteListEntry(string filter)
        {
            EnsureClientPrivileges();

            _serviceconfiguration.RemoveWhiteListPattern(filter);

            PushBanList();
        }

        public BannedAddressDTO[] GetTemporarilyBannedIPs()
        {
            EnsureClientPrivileges();

            lock (_syncObject)
            {
                List<IPAddress> polled = new List<IPAddress>(_lastPolledTempBans);
                polled.RemoveAll(p => _serviceconfiguration.BlacklistAddresses.Contains(p));
                polled.RemoveAll(p => IsWhiteListed(p));

                var polledSet = new HashSet<IPAddress>(polled);
                var details = BanMapper.Merge(SnapshotLogTasks().OfType<IPBlockingLogTask>().SelectMany(t => t.GetBanDetails())
                    .Where(b => polledSet.Contains(b.Address))).ToDictionary(d => d.Address);

                //an address polled but without details (e.g. lock just lapsed) is still listed, address only
                return polled.Select(ip => BanMapper.ToDto(details.TryGetValue(ip, out BanInfo d) ? d : new BanInfo { Address = ip })).ToArray();
            }
        }

        public IList<LogEntryDTO> GetConsoleHistory()
        {
            EnsureClientPrivileges();

            lock (_syncObject)
            {
                return _logger.GetConsoleHistory().Select(entry => new LogEntryDTO() { 
                    Date = entry.Date, 
                    Message = entry.Message, 
                    Severity = (SeverityLevelDTO)Enum.Parse(typeof(SeverityLevelDTO), entry.Severity.ToString()) }).ToList();
            }
        }

        #endregion

        #region protected operations

        protected override void Dispose(bool disposing)
        {
            if(_disposed)
            {
                return;
            }

            if (disposing)
            {
                _firewallApi.Dispose();
                _wakeWorker.Dispose();
            }

            _disposed = true;

            base.Dispose(disposing);
        }

        protected override void OnStart(string[] args)
        {
            lock (_syncObject)
            {
                _serviceHost = new ServiceHost(this, new Uri[] { new Uri("net.pipe://localhost") });
                var binding = new NetNamedPipeBinding();
                
                _serviceHost.AddServiceEndpoint(typeof(IEvlWatcherService), binding, "EvlWatcher");
                _serviceHost.Open();

                _workerThread = new Thread(new ThreadStart(Run))
                {
                    IsBackground = true
                };
                _workerThread.Start();
            }
        }

        protected override void OnStop()
        {
            _serviceHost.Close();

            //signal the thread to stop
            lock (_syncObject)
            {
                _stop = true;
            }
            _wakeWorker.Set();

            DateTime start = DateTime.Now;

            //wait for the thread to come back
            while (_workerThread.IsAlive)
            {
                try
                {
                    Thread.Sleep(100);
                }
                catch
                {
                }
                //if the thread doesnt come back in 5s post error and exit hard
                if (DateTime.Now.Subtract(start).TotalSeconds > 5)
                {
                    _logger.Dump("Service could not terminate normally.", SeverityLevel.Warning);
                    return;
                }
            }

            _logger.Dump("Service terminated OK", SeverityLevel.Info);
        }

        #endregion

        #region private operations

        /// <summary>
        /// ensures the requestor is authenticated as privileged user
        /// </summary>
        private void EnsureClientPrivileges()
        {
            if (!IsClientAdministrator())
            {
                _logger.Dump($"There was an attempt to access the named pipe without authorization. ({ServiceSecurityContext.Current.WindowsIdentity.Name})", SeverityLevel.Warning);
                throw new FaultException<ServiceFaultDTO>(
                    new ServiceFaultDTO(
                        ServiceErorCode.clientNotAdministrator,
                        $"Your account {ServiceSecurityContext.Current.WindowsIdentity.Name} is not an Administrator! Please run this software with Administrator privileges. The client will exit..."
                        , true), "error"
                    );
            }
        }

        /// <summary>
        /// creates generic log tasks from configuration, returns them in a fresh list (the live list is untouched)
        /// </summary>
        private List<LogTask> InitWorkersFromConfig(IQueryable<IPersistentTaskConfiguration> taskConfigurations)
        {
            var result = new List<LogTask>();

            lock (_syncObject)
            {
                List<IPersistentTaskConfiguration> configs = taskConfigurations.ToList();

                foreach (var config in configs.Where(c => c.Active == false))
                    _logger.Dump($"Skipped {config.TaskName} (set inactive)", SeverityLevel.Info);

                foreach (var config in configs.Where(c => c.Active == true))
                {
                    try
                    {
                        result.Add(_genericTaskFactory.CreateFromConfiguration(config));
                    }
                    catch (Exception ex)
                    {
                        //a single broken rule (e.g. hand edited invalid regex) must not take the others down
                        _logger.Dump($"Rule {config.TaskName} could not be loaded and is skipped:", SeverityLevel.Error);
                        _logger.Dump(ex, SeverityLevel.Error);
                    }
                }
            }

            return result;
        }

        /// <summary>
        /// copy of the live task list, safe to iterate while WCF calls or a reload change the live one
        /// </summary>
        private List<LogTask> SnapshotLogTasks()
        {
            lock (_syncObject)
            {
                return _logTasks.ToList();
            }
        }

        /// <summary>
        /// the names of all event logs on this machine (case insensitive)
        /// </summary>
        private static HashSet<string> GetEventLogNames()
        {
            using (var session = new EventLogSession())
            {
                return new HashSet<string>(session.GetLogNames(), StringComparer.OrdinalIgnoreCase);
            }
        }

        private static FaultException<ServiceFaultDTO> InvalidRuleFault(string message)
        {
            return new FaultException<ServiceFaultDTO>(new ServiceFaultDTO(ServiceErorCode.invalidRule, message), "invalid rule");
        }

        /// <summary>
        /// asks the worker thread to reload the configuration (without touching the firewall) and wakes it up
        /// </summary>
        private void RequestReload()
        {
            lock (_syncObject)
            {
                _reloadRequested = true;
                _wakeWorker.Set();
            }
        }

        /// <summary>
        /// Copies the in-memory ban state of every generic task in <paramref name="oldTasks"/> to the task with the same name in
        /// <paramref name="newTasks"/>. Tasks without a counterpart, and tasks that are not <see cref="GenericIPBlockingTask"/>, are ignored.
        /// </summary>
        internal static void CarryOverByName(IEnumerable<LogTask> oldTasks, IEnumerable<LogTask> newTasks)
        {
            var previousByName = new Dictionary<string, GenericIPBlockingTask>();
            foreach (GenericIPBlockingTask previous in oldTasks.OfType<GenericIPBlockingTask>())
                previousByName[previous.Name] = previous;

            foreach (GenericIPBlockingTask fresh in newTasks.OfType<GenericIPBlockingTask>())
            {
                if (fresh.Name != null && previousByName.TryGetValue(fresh.Name, out GenericIPBlockingTask old))
                    fresh.CarryOverStateFrom(old);
            }
        }

        /// <summary>
        /// reports the control flags
        /// </summary>
        private void ReadControlFlags(out bool stop, out bool reload)
        {
            lock (_syncObject)
            {
                stop = _stop;
                reload = _reloadRequested;
            }
        }

        /// <summary>
        /// reloads the configuration and swaps the live task list. Ban state is carried over by rule name, the firewall is never touched.
        /// </summary>
        private void ReloadTasks()
        {
            lock (_syncObject)
            {
                _reloadRequested = false;
                _wakeWorker.Reset();

                //reload configuration in case of external changes
                _serviceconfiguration.Load();

                //country data refresh follows <CountryDataAutoUpdate>; only touch the timer when the setting changed
                if (_countryData != null && _appliedCountryAutoUpdate != _serviceconfiguration.CountryDataAutoUpdate)
                {
                    _appliedCountryAutoUpdate = _serviceconfiguration.CountryDataAutoUpdate;
                    _countryData.SetAutoUpdate(_appliedCountryAutoUpdate.Value);
                }

                //create generic tasks from configuration
                List<LogTask> newTasks = InitWorkersFromConfig(_serviceconfiguration.TaskConfigurations);

                //swap in one step so a WCF call never sees a task set without its ban state
                CarryOverByName(_logTasks, newTasks);
                _logTasks.Clear();
                _logTasks.AddRange(newTasks);
                _logTasksPerfWarningIssued.Clear();
            }
        }

        private void ClearFirewallOnStop()
        {
            try
            {
                _firewallApi.ClearIPBanList();
            }
            catch (Exception ex)
            {
                _logger.Dump(ex, SeverityLevel.Warning);
            }
        }

        /// <summary>
        /// returns true when given address is whitelisted and should not be banned
        /// </summary>
        private bool IsWhiteListed(IPAddress address)
        {
            return _serviceconfiguration.WhitelistPatterns
                .Any(p => IsPatternMatch(address, p));
        }

        /// <summary>
        /// Pushes the current ban list down into the system API
        /// </summary>
        private void PushBanList()
        {
            lock (_syncObject)
            {
                List<IPAddress> banList = _lastPolledTempBans
                    .Union(_serviceconfiguration.BlacklistAddresses)
                    .Distinct()
                    .Where(address => !IsWhiteListed(address))
                    .Where(address => !address.Equals(IPAddress.Any))
                    .ToList();

                _firewallApi.AdjustIPBanList(banList);

                foreach (IPAddress ip in _lastBannedIPs.Where(ip => !banList.Contains(ip)))
                    _logger.Dump($"Removed {ip} from the ban list", SeverityLevel.Info);

                foreach (IPAddress ip in banList.Where(ip => !_lastBannedIPs.Contains(ip)))
                    _logger.Dump($"Banned {ip}", SeverityLevel.Info);

                _lastBannedIPs = banList;
                _logger.Dump($"Pushed {banList.Count} IPs down to the firewall for banning.", SeverityLevel.Debug);
            }
        }

        private bool IsPatternMatch(IPAddress i, string pattern)
        {
            string s = i.ToString();
            string p = WildcardToRegexConverter.WildcardToRegex(pattern);
            Regex regex = new Regex(p);
            return regex.IsMatch(s);
        }

        private DateTime? _logonReadFailureLoggedAt;

        /// <summary>
        /// Reads the recent successful logons once and hands the same map to every active rule that skips logged-in addresses.
        /// The Security log is not queried when no rule needs it. A failing read counts as "no logons" for this scan.
        /// </summary>
        private void UpdateSuccessfulLogons(SuccessfulLogonReader reader)
        {
            List<GenericIPBlockingTask> skipping = SnapshotLogTasks()
                .OfType<GenericIPBlockingTask>()
                .Where(t => t.Active && t.SkipLoggedInAddresses)
                .ToList();
            if (skipping.Count == 0)
                return;

            Dictionary<IPAddress, DateTime> logons;
            try
            {
                logons = reader.Read();
            }
            catch (Exception e)
            {
                //full exception once per reader, then at most hourly, so a persistent failure does not flood the log every cycle
                if (!_logonReadFailureLoggedAt.HasValue || DateTime.Now - _logonReadFailureLoggedAt.Value >= TimeSpan.FromHours(1))
                {
                    _logonReadFailureLoggedAt = DateTime.Now;
                    _logger.Dump(e);
                }
                logons = new Dictionary<IPAddress, DateTime>();
            }

            foreach (GenericIPBlockingTask t in skipping)
                t.SuccessfulLogons = logons;
        }

        /// <summary>
        /// Worker thread. Outer loop: (re)load rules and swap the task set, inner loop: scan, poll, push bans, sleep.
        /// A reload request leaves the inner loop and starts the outer loop again, it never touches the firewall.
        /// Only a stop request clears the firewall.
        /// </summary>
        private void Run()
        {
            try
            {
                //survives reloads so OnlyNew tasks do not miss events of the reload window
                var eventTypesToLastEvent = new Dictionary<string, DateTime>();
                bool loadedOnce = false;

                while (true)
                {
                    bool stopRequested, reloadRequested;
                    ReadControlFlags(out stopRequested, out reloadRequested);
                    if (stopRequested)
                    {
                        ClearFirewallOnStop();
                        return;
                    }

                    //reload configuration (also in case of external changes) and swap the task set
                    try
                    {
                        ReloadTasks();
                        loadedOnce = true;
                    }
                    catch (Exception loadException)
                    {
                        _logger.Dump(loadException, SeverityLevel.Error);
                        if (!loadedOnce)
                            throw;

                        _logger.Dump("Reloading the rules failed, the previous rules stay in effect.", SeverityLevel.Error);
                    }

                    //prepare datastructures
                    Dictionary<string, List<LogTask>> requiredEventTypesToLogTasks = new Dictionary<string, List<LogTask>>();
                    foreach (LogTask l in SnapshotLogTasks())
                    {
                        foreach (string s in l.EventPath)
                        {
                            if (!requiredEventTypesToLogTasks.ContainsKey(s))
                                requiredEventTypesToLogTasks[s] = new List<LogTask>();

                            requiredEventTypesToLogTasks[s].Add(l);
                        }
                    }

                    var logonReader = new SuccessfulLogonReader(_logger);
                    _logonReadFailureLoggedAt = null;

                    var eventTypesToMaxAge = new Dictionary<string, int>();
                    var eventTypesToNewEvents = new Dictionary<string, List<ExtractedEventRecord>>();
                    var eventTypesToTimeFramedEvents = new Dictionary<string, List<ExtractedEventRecord>>();

                    //load structure so that only required events are read
                    foreach (string requiredEventType in requiredEventTypesToLogTasks.Keys)
                    {
                        if (!eventTypesToLastEvent.ContainsKey(requiredEventType))
                            eventTypesToLastEvent.Add(requiredEventType, DateTime.Now);
                        eventTypesToMaxAge.Add(requiredEventType, 0);
                        foreach (LogTask t in requiredEventTypesToLogTasks[requiredEventType])
                        {
                            if (!t.OnlyNew && eventTypesToMaxAge[requiredEventType] < t.EventAge)
                                eventTypesToMaxAge[requiredEventType] = t.EventAge;
                        }
                    }

                    //start monitoring the logs
                    while (true)
                    {
                        DateTime scanStart = DateTime.Now;

                        _logger.Dump($"Scanning the logs now.", SeverityLevel.Debug);
                        

                        DateTime referenceTimeForTimeFramedEvents = DateTime.Now;
                        try
                        {
                            eventTypesToNewEvents.Clear();
                            eventTypesToTimeFramedEvents.Clear();

                            //first read all relevant events (events that are required by any of the tasks)
                            foreach (string requiredEventType in requiredEventTypesToLogTasks.Keys.ToList())
                            {
                                _logger.Dump($"Scanning {requiredEventType}", SeverityLevel.Debug);
                                eventTypesToNewEvents.Add(requiredEventType, new List<ExtractedEventRecord>());
                                eventTypesToTimeFramedEvents.Add(requiredEventType, new List<ExtractedEventRecord>());

                                var eventLogQuery = new EventLogQuery(requiredEventType, PathType.LogName)
                                {
                                    ReverseDirection = true
                                };

                                try
                                {
                                    //if you crash here, you are not admin, try to restart as admin
                                    using (var eventLogReader = new EventLogReader(eventLogQuery))
                                    {
                                        EventRecord r;

                                        while ((r = eventLogReader.ReadEvent()) != null)
                                        {
                                            //r.Dispose();
                                            if (!r.TimeCreated.HasValue)
                                                continue;

                                            ExtractedEventRecord eer = new ExtractedEventRecord()
                                            {
                                                TimeCreated = r.TimeCreated.Value,
                                                Xml = r.ToXml()
                                            };

                                            r.Dispose();

                                            bool canbreak = false;

                                            //fill new event list
                                            if (r.TimeCreated > eventTypesToLastEvent[requiredEventType])
                                            {
                                                eventTypesToNewEvents[requiredEventType].Add(eer);
                                                eventTypesToLastEvent[requiredEventType] = r.TimeCreated.Value;
                                            }
                                            else
                                                canbreak = true;

                                            //fill time framed event list
                                            if (r.TimeCreated > referenceTimeForTimeFramedEvents.Subtract(new TimeSpan(0, 0, eventTypesToMaxAge[requiredEventType])))
                                                eventTypesToTimeFramedEvents[requiredEventType].Add(eer);
                                            else if (canbreak)
                                                break;
                                        }
                                    }
                                }
                                catch (EventLogNotFoundException)
                                {
                                    _logger.Dump($"Event Log {requiredEventType} was not found, tasks that require these events will not work and are disabled.", SeverityLevel.Info);
                                    lock (_syncObject)
                                    {
                                        _logTasks.RemoveAll(l => l.EventPath.Contains(requiredEventType));
                                    }
                                    requiredEventTypesToLogTasks.Remove(requiredEventType);

                                }
                            }

                            _logger.Dump($"Scanning finished in {DateTime.Now.Subtract(scanStart).TotalMilliseconds}[ms] ", SeverityLevel.Debug);

                            //all event logs are read now: read the successful logons last so a 4624 written in between is not missed (outside any lock)
                            UpdateSuccessfulLogons(logonReader);

                            //then supply the events to the requesting tasks
                            foreach (string key in requiredEventTypesToLogTasks.Keys)
                            {
                                foreach (LogTask t in requiredEventTypesToLogTasks[key])
                                {
                                    if (t.OnlyNew)
                                        t.ProvideEvents(eventTypesToNewEvents[key]);
                                    else
                                    {
                                        var eventsForThisTask = new List<ExtractedEventRecord>();
                                        foreach (ExtractedEventRecord e in eventTypesToTimeFramedEvents[key])
                                        {
                                            if (e.TimeCreated > referenceTimeForTimeFramedEvents.Subtract(new TimeSpan(0, 0, t.EventAge)))
                                                eventsForThisTask.Add(e);
                                        }

                                        if (eventsForThisTask.Count > 0)
                                            _logger.Dump($"Provided {eventsForThisTask.Count} events for {t.Name}", SeverityLevel.Verbose);

                                        if (eventsForThisTask.Count > 0)
                                        {
                                            var start = Stopwatch.GetTimestamp();

                                            t.ProvideEvents(eventsForThisTask);

                                            var end = Stopwatch.GetTimestamp();

                                            if (end - start > 50000000)
                                            {
                                                if (!_logTasksPerfWarningIssued.ContainsKey(t) || DateTime.Now > _logTasksPerfWarningIssued[t].AddHours(24))
                                                {
                                                    _logger.Dump($"Warning: Task {t.Name} takes a lot of resources. This can have different reasons, maybe you get a lot of events (problems in domain configuration, stale hidden credentials..), or the event processing is too slow. This can cause EvlWatcher to produce CPU spikes. Try better boosters, or try to find the root problem,", SeverityLevel.Warning);
                                                    _logTasksPerfWarningIssued[t] = DateTime.Now;
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            List<IPAddress> polledTempBansOfThisCycle = new List<IPAddress>();
                            List<BanInfo> polledPermaBansOfThisCycle = new List<BanInfo>();

                            //let the tasks poll which ips they want to have blocked / or permanently banned
                            foreach (LogTask t in SnapshotLogTasks())
                            {
                                if (t is IPBlockingLogTask ipTask)
                                {
                                    List<IPAddress> polledTempBansOfThisTask = ipTask.GetTempBanVictims();
                                    List<BanInfo> polledPermaBansOfThisTask = ipTask.GetPermaBanVictimsWithDetails();

                                    _logger.Dump($"Polled {t.Name} and got {polledTempBansOfThisTask.Where(p => !IsWhiteListed(p)).Count()} temporary and {polledPermaBansOfThisTask.Where(p => !IsWhiteListed(p.Address)).Count()} permanent ban(s)", SeverityLevel.Verbose);

                                    polledPermaBansOfThisCycle.AddRange(polledPermaBansOfThisTask);
                                    polledTempBansOfThisCycle.AddRange(polledTempBansOfThisTask.Where(ip => !polledTempBansOfThisCycle.Contains(ip)).ToList());
                                }
                            }

                            _logger.Dump($"\r\n-----Cycle complete, sleeping {_serviceconfiguration.EventLogInterval} s......\r\n", SeverityLevel.Debug);

                            //one entry per address, even when several rules made it permanent in this cycle
                            SetPermanentBanInternal(BanMapper.Merge(polledPermaBansOfThisCycle).Where(p => !IsWhiteListed(p.Address)), pushBanList: false);
                            _lastPolledTempBans = polledTempBansOfThisCycle;
                            
                            PushBanList();
                        }
                        catch (Exception executionException)
                        {
                            _logger.Dump(executionException, SeverityLevel.Error);
                        }

                        //wait for next iteration, kill signal or reload request (an already pending request skips the sleep)
                        ReadControlFlags(out stopRequested, out reloadRequested);
                        if (!stopRequested && !reloadRequested)
                        {
                            _wakeWorker.WaitOne(TimeSpan.FromSeconds(_serviceconfiguration.EventLogInterval));

                            ReadControlFlags(out stopRequested, out reloadRequested);
                        }

                        //stop wins over reload; this is the only path that clears the firewall
                        if (stopRequested)
                        {
                            ClearFirewallOnStop();
                            return;
                        }

                        //reload: no firewall call, bans carry over
                        if (reloadRequested)
                            break;
                    }
                }
            }
            catch (Exception e)
            {
                _logger.Dump(e, SeverityLevel.Error);
                Stop();
            }
        }

        private void SetPermanentBanInternal(IEnumerable<BanInfo> bans, bool pushBanList=true)
        {
            foreach (BanInfo ban in bans)
                _serviceconfiguration.AddBlackListAddress(ban.Address, ban);

            if (pushBanList)
                PushBanList();
        }


        #endregion

        #region public static operations

        public static void Main()
        {
            //build dependencies
            ILogger logger = new DefaultLogger();
            IPersistentServiceConfiguration serviceConfiguration = new XmlServiceConfiguration(logger);

            // country data lives next to config.xml in geo\ (installer copy, refreshed weekly from the registries)
            string geoFolder = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(ConfigFile.Path), "geo");
            var countryData = new Geo.CountryDataService(geoFolder, new Geo.HttpRegistryDownloader(), logger, () => DateTime.UtcNow);
            try
            {
                countryData.Start(false); // the weekly refresh follows <CountryDataAutoUpdate> once config.xml is loaded
            }
            catch (Exception e)
            {
                // broken country data must never keep the service from starting: rules then use their normal limits
                logger.Dump(e, SeverityLevel.Warning);
            }
            IGenericTaskFactory genericTaskFactory = new DefaultGenericTaskFactory(logger, countryData);

            if (!Environment.UserInteractive)
            {
                Run(new EvlWatcher(logger, serviceConfiguration, genericTaskFactory, countryData));
            }
            else
            {
                //debug
                EvlWatcher w = new EvlWatcher(logger, serviceConfiguration, genericTaskFactory, countryData);
                w.OnStart(null);
                Thread.Sleep(60000000);
                w.OnStop();
            }
        }

        public void SaveGlobalConfig(SeverityLevelDTO logLevel, int consoleBackLog, int checkInterval)
        {
            EnsureClientPrivileges();

            _serviceconfiguration.LogLevel = (SeverityLevel) Enum.Parse(typeof(SeverityLevel), logLevel.ToString());
            _serviceconfiguration.ConsoleBackLog = consoleBackLog;
            _serviceconfiguration.EventLogInterval = checkInterval;
        }

        public void RemoveTemporaryBan(string addressString)
        {
            EnsureClientPrivileges();

            IPAddress address = IPAddress.Parse(addressString);

            lock (_syncObject)
            {
                _logger.Dump($"Removing IP {address} from temporary ban list", SeverityLevel.Info);
                foreach (var ipBlockingTask in _logTasks.Where(t => t is IPBlockingLogTask).Select(t => t as IPBlockingLogTask))
                {
                    ipBlockingTask.Forget(address);
                }
                _lastPolledTempBans.Remove(address);
                PushBanList();
            }
        }

        public void SetPermanentBans(string[] addresses)
        {
            EnsureClientPrivileges();

            SetPermanentBanInternal(ManualPermanentBans(addresses.Select(IPAddress.Parse).ToArray()));
        }

        #endregion
    }
}
