using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using EvlWatcher.WCF.DTO;
using EvlWatcherConsole.MVVMBase;

namespace EvlWatcherConsole.ViewModel
{
    /// <summary>One line of the temporary or permanent ban list: the address plus what the service knows about the ban.</summary>
    public sealed class BannedAddressRow : GuiObject
    {
        #region private members

        private const string DateTimePattern = "yyyy-MM-dd HH:mm";
        private const string TimePattern = "HH:mm";
        private const string Dash = "–";
        private const string Unknown = "unknown";
        private const string Never = "Never";

        private DateTime? _bannedSince;
        private DateTime? _bannedUntil;
        private int? _strikes;
        private int? _attempts;
        private string _rules;

        #endregion

        #region public .ctor

        public BannedAddressRow(IPAddress address, bool isPermanent)
        {
            Address = address;
            IsPermanent = isPermanent;
        }

        #endregion

        #region public properties

        public IPAddress Address { get; }

        public bool IsPermanent { get; }

        /// <summary>Local time.</summary>
        public DateTime? BannedSince => _bannedSince;

        /// <summary>Local time.</summary>
        public DateTime? BannedUntil => _bannedUntil;

        public int? Strikes => _strikes;

        public int? Attempts => _attempts;

        public string Rules => _rules;

        public string BannedSinceText => _bannedSince.HasValue
            ? _bannedSince.Value.ToString(DateTimePattern, CultureInfo.InvariantCulture)
            : Missing;

        /// <summary>"Temporary" or "Permanent", for the merged ban list.</summary>
        public string KindText => IsPermanent ? "Permanent" : "Temporary";

        /// <summary>"Never" for a permanent ban, otherwise the end of the temporary ban.</summary>
        public string BannedUntilText => IsPermanent ? Never : FormatUntil(_bannedUntil, DateTime.Now);

        public string StrikesText => _strikes.HasValue ? _strikes.Value.ToString(CultureInfo.InvariantCulture) : Missing;

        public string AttemptsText => _attempts.HasValue ? _attempts.Value.ToString(CultureInfo.InvariantCulture) : Missing;

        public string RulesText => string.IsNullOrWhiteSpace(_rules) ? Missing : _rules;

        private string Missing => IsPermanent ? Unknown : Dash;

        #endregion

        #region public operations

        /// <summary>Converts a service DTO (UTC times) to a row (local times).</summary>
        public static BannedAddressRow FromDto(BannedAddressDTO dto, bool isPermanent)
        {
            var row = new BannedAddressRow(IPAddress.Parse(dto.Address), isPermanent);
            row.SetDetails(ToLocal(dto.BannedSince), ToLocal(dto.BannedUntil), dto.Strikes, dto.Attempts, dto.Rules);
            return row;
        }

        /// <summary>"HH:mm" when the ban ends today, "yyyy-MM-dd HH:mm" otherwise, an en dash without a value.</summary>
        public static string FormatUntil(DateTime? until, DateTime now)
        {
            if (!until.HasValue)
                return Dash;
            string pattern = until.Value.Date == now.Date ? TimePattern : DateTimePattern;
            return until.Value.ToString(pattern, CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Makes <paramref name="target"/> equal to <paramref name="fresh"/> by address: removes rows that are gone,
        /// updates existing rows in place (the same instances, so selection survives) and appends new ones.
        /// </summary>
        public static void Sync(ObservableCollection<BannedAddressRow> target, IList<BannedAddressRow> fresh)
        {
            var freshByAddress = new Dictionary<IPAddress, BannedAddressRow>();
            foreach (BannedAddressRow row in fresh)
                freshByAddress[row.Address] = row;

            for (int i = target.Count - 1; i >= 0; i--)
                if (!freshByAddress.ContainsKey(target[i].Address))
                    target.RemoveAt(i);

            var existing = new HashSet<IPAddress>();
            foreach (BannedAddressRow row in target)
            {
                row.UpdateFrom(freshByAddress[row.Address]);
                // "HH:mm" vs the full date depends on the current day, so re-evaluate it on every refresh
                row.Notify(nameof(BannedUntilText));
                existing.Add(row.Address);
            }

            foreach (BannedAddressRow row in fresh)
                if (existing.Add(row.Address))
                    target.Add(row);
        }

        /// <summary>
        /// Makes <paramref name="target"/> hold exactly the rows of <paramref name="sources"/>, in that order, using the
        /// same instances (so selection survives): rows that are gone are removed, others moved or inserted in place.
        /// </summary>
        public static void Merge(ObservableCollection<BannedAddressRow> target, params IEnumerable<BannedAddressRow>[] sources)
        {
            var wanted = new List<BannedAddressRow>();
            foreach (IEnumerable<BannedAddressRow> source in sources)
                wanted.AddRange(source);
            var wantedSet = new HashSet<BannedAddressRow>(wanted);

            for (int i = target.Count - 1; i >= 0; i--)
                if (!wantedSet.Contains(target[i]))
                    target.RemoveAt(i);

            for (int i = 0; i < wanted.Count; i++)
            {
                BannedAddressRow row = wanted[i];
                if (i < target.Count && ReferenceEquals(target[i], row))
                    continue;
                int current = target.IndexOf(row);
                if (current >= 0)
                    target.Move(current, i);
                else
                    target.Insert(i, row);
            }
        }

        public override string ToString() => Address.ToString();

        #endregion

        #region private operations

        private static DateTime? ToLocal(DateTime? utc)
        {
            if (!utc.HasValue)
                return null;
            DateTime value = utc.Value.Kind == DateTimeKind.Unspecified
                ? DateTime.SpecifyKind(utc.Value, DateTimeKind.Utc)
                : utc.Value;
            return value.ToLocalTime();
        }

        private void UpdateFrom(BannedAddressRow other)
        {
            SetDetails(other._bannedSince, other._bannedUntil, other._strikes, other._attempts, other._rules);
        }

        private void SetDetails(DateTime? since, DateTime? until, int? strikes, int? attempts, string rules)
        {
            if (_bannedSince != since)
            {
                _bannedSince = since;
                Notify(nameof(BannedSince));
                Notify(nameof(BannedSinceText));
            }
            if (_bannedUntil != until)
            {
                _bannedUntil = until;
                Notify(nameof(BannedUntil));
                Notify(nameof(BannedUntilText));
            }
            if (_strikes != strikes)
            {
                _strikes = strikes;
                Notify(nameof(Strikes));
                Notify(nameof(StrikesText));
            }
            if (_attempts != attempts)
            {
                _attempts = attempts;
                Notify(nameof(Attempts));
                Notify(nameof(AttemptsText));
            }
            if (_rules != rules)
            {
                _rules = rules;
                Notify(nameof(Rules));
                Notify(nameof(RulesText));
            }
        }

        #endregion
    }
}
