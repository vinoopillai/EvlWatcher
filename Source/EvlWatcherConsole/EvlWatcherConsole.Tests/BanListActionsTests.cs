using System.Collections.Generic;
using System.Net;
using EvlWatcher.WCF.DTO;
using EvlWatcherConsole.Model;
using EvlWatcherConsole.ViewModel;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcherConsole.Tests
{
    [TestClass]
    public class BanListActionsTests
    {
        private sealed class FakeClient : IBanListClient
        {
            public readonly List<string> Calls = new List<string>();
            public void RemoveTemporaryBan(IPAddress a) => Calls.Add("RemoveTemporaryBan " + a);
            public void AddPermanentIPBan(IPAddress a) => Calls.Add("AddPermanentIPBan " + a);
            public void AddPermanentIPBans(IPAddress[] a) => Calls.Add("AddPermanentIPBans " + a.Length);
            public void RemovePermanentIPBan(IPAddress a) => Calls.Add("RemovePermanentIPBan " + a);
            public void AddWhiteListEntry(string s) => Calls.Add("AddWhiteListEntry " + s);
            public void RemoveWhiteListEntry(string s) => Calls.Add("RemoveWhiteListEntry " + s);
        }

        private static BannedAddressRow Row(bool permanent) =>
            BannedAddressRow.FromDto(new BannedAddressDTO { Address = "203.0.113.7" }, permanent);

        [TestMethod]
        public void WhitelistPermanentRemovesThenAdds()
        {
            var client = new FakeClient();
            new BanListActions(client, () => true).WhitelistPermanent.Execute(Row(true));
            CollectionAssert.AreEqual(new[] { "RemovePermanentIPBan 203.0.113.7", "AddWhiteListEntry 203.0.113.7" }, client.Calls);
        }

        [TestMethod]
        public void EachRowCommandCallsItsClientMethod()
        {
            var client = new FakeClient();
            var actions = new BanListActions(client, () => true);
            actions.LiftTemporaryBan.Execute(Row(false));
            actions.BanPermanently.Execute(Row(false));
            actions.WhitelistTemporary.Execute(Row(false));
            actions.RemovePermanentBan.Execute(Row(true));
            actions.RemoveWhiteListEntry.Execute("192.168.*");
            CollectionAssert.AreEqual(new[]
            {
                "RemoveTemporaryBan 203.0.113.7", "AddPermanentIPBan 203.0.113.7", "AddWhiteListEntry 203.0.113.7",
                "RemovePermanentIPBan 203.0.113.7", "RemoveWhiteListEntry 192.168.*"
            }, client.Calls);
        }

        [TestMethod]
        public void CommandsDisabledWhenServiceNotResponding()
        {
            bool responding = false;
            var actions = new BanListActions(new FakeClient(), () => responding);
            Assert.IsFalse(actions.LiftTemporaryBan.CanExecute(Row(false)));
            Assert.IsFalse(actions.RemoveWhiteListEntry.CanExecute("10.0.*"));

            responding = true;
            Assert.IsTrue(actions.LiftTemporaryBan.CanExecute(Row(false)));
            Assert.IsTrue(actions.RemoveWhiteListEntry.CanExecute("10.0.*"));
        }

        [TestMethod]
        public void CommandsDisabledForMissingOrWrongParameter()
        {
            var actions = new BanListActions(new FakeClient(), () => true);
            Assert.IsFalse(actions.BanPermanently.CanExecute(null));
            Assert.IsFalse(actions.BanPermanently.CanExecute("203.0.113.7"));
            Assert.IsFalse(actions.RemoveWhiteListEntry.CanExecute(null));
            Assert.IsFalse(actions.RemoveWhiteListEntry.CanExecute(Row(false)));
        }
    }
}
