using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using EvlWatcher.DTOs;
using EvlWatcher.WCF.DTO;

namespace EvlWatcher.Config
{
    /// <summary>
    /// Merges per-rule ban details and maps them to the WCF DTO.
    /// </summary>
    internal static class BanMapper
    {
        /// <summary>one entry per address: earliest start, latest end, highest strikes, summed attempts, rule names joined</summary>
        internal static List<BanInfo> Merge(IEnumerable<BanInfo> perRule)
        {
            var result = new List<BanInfo>();
            foreach (var group in perRule.GroupBy(b => b.Address))
            {
                var items = group.ToList();
                var attempts = items.Where(i => i.Attempts.HasValue).Select(i => i.Attempts.Value).ToList();
                var strikes = items.Where(i => i.Strikes.HasValue).Select(i => i.Strikes.Value).ToList();
                var starts = items.Where(i => i.BannedAt.HasValue).Select(i => i.BannedAt.Value).ToList();
                var ends = items.Where(i => i.Until.HasValue).Select(i => i.Until.Value).ToList();
                result.Add(new BanInfo
                {
                    Address = group.Key,
                    BannedAt = starts.Count > 0 ? starts.Min() : (DateTime?)null,
                    Until = ends.Count > 0 ? ends.Max() : (DateTime?)null,
                    Strikes = strikes.Count > 0 ? strikes.Max() : (int?)null,
                    Attempts = attempts.Count > 0 ? attempts.Sum() : (int?)null,
                    Rules = string.Join(", ", items.Select(i => i.Rules).Where(r => !string.IsNullOrEmpty(r)).Distinct())
                });
            }
            return result;
        }

        internal static BannedAddressDTO ToDto(BanInfo b)
        {
            return new BannedAddressDTO
            {
                Address = b.Address.ToString(),
                BannedSince = b.BannedAt?.ToUniversalTime(),
                BannedUntil = b.Until?.ToUniversalTime(),
                Strikes = b.Strikes,
                Attempts = b.Attempts,
                Rules = b.Rules
            };
        }

        internal static BanInfo ManualBan(IPAddress address, DateTime now)
        {
            return new BanInfo { Address = address, BannedAt = now, Until = null, Strikes = null, Attempts = null, Rules = "manual" };
        }
    }
}
