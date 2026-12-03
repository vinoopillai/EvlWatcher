using System;
using System.Windows.Input;
using EvlWatcherConsole.Model;
using EvlWatcherConsole.MVVMBase;

namespace EvlWatcherConsole.ViewModel
{
    /// <summary>
    /// The row buttons of the ban lists and the whitelist. Every command takes its row (or whitelist pattern)
    /// as the command parameter and is disabled while the service does not respond.
    /// </summary>
    public sealed class BanListActions
    {
        #region private members

        private readonly IBanListClient _client;
        private readonly Func<bool> _isServiceResponding;

        #endregion

        #region public .ctor

        public BanListActions(IBanListClient client, Func<bool> isServiceResponding)
        {
            _client = client;
            _isServiceResponding = isServiceResponding;

            LiftTemporaryBan = RowCommand(row => _client.RemoveTemporaryBan(row.Address));
            BanPermanently = RowCommand(row => _client.AddPermanentIPBan(row.Address));
            WhitelistTemporary = RowCommand(row => _client.AddWhiteListEntry(row.Address.ToString()));
            WhitelistPermanent = RowCommand(row =>
            {
                _client.RemovePermanentIPBan(row.Address);
                _client.AddWhiteListEntry(row.Address.ToString());
            });
            RemovePermanentBan = RowCommand(row => _client.RemovePermanentIPBan(row.Address));
            RemoveWhiteListEntry = new RelayCommand(
                p => _client.RemoveWhiteListEntry((string)p),
                p => _isServiceResponding() && p is string);
        }

        #endregion

        #region public properties

        public ICommand LiftTemporaryBan { get; }

        public ICommand BanPermanently { get; }

        public ICommand WhitelistTemporary { get; }

        /// <summary>Removes the permanent ban, then whitelists the address.</summary>
        public ICommand WhitelistPermanent { get; }

        public ICommand RemovePermanentBan { get; }

        public ICommand RemoveWhiteListEntry { get; }

        #endregion

        #region private operations

        private ICommand RowCommand(Action<BannedAddressRow> action)
        {
            return new RelayCommand(
                p => action((BannedAddressRow)p),
                p => _isServiceResponding() && p is BannedAddressRow);
        }

        #endregion
    }
}
