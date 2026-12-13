using EvlWatcherConsole.View;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace EvlWatcherConsole.Tests
{
    [TestClass]
    public class ListColumnFillTests
    {
        [TestMethod]
        public void FillColumnTakesTheWidthTheOthersLeave()
        {
            // 900 wide list, 724 for the fixed columns, 30 for border, padding and scroll bar
            Assert.AreEqual(146, MainWindow.FillWidth(900, 724, 120));
        }

        [TestMethod]
        public void FillColumnNeverShrinksBelowItsMinimum()
        {
            Assert.AreEqual(120, MainWindow.FillWidth(700, 724, 120));
            Assert.AreEqual(120, MainWindow.FillWidth(0, 724, 120));
        }

        [TestMethod]
        public void FillWidthIsWholePixels()
        {
            Assert.AreEqual(146, MainWindow.FillWidth(900.7, 724, 120));
        }
    }
}
