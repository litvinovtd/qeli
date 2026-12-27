namespace QeliWin;

internal static class FatalErrorDialogSelfTest
{
    internal static void Run(Action<string, bool> check)
    {
        var dialog = new FatalErrorDialog();
        int shown = 0, failures = 0;
        void Show() => Interlocked.Increment(ref shown);
        void OnFailure(Exception _) => Interlocked.Increment(ref failures);

        dialog.ShowOnce(() =>
        {
            Show();
            dialog.ShowOnce(Show, OnFailure);
        }, OnFailure);
        dialog.ShowOnce(Show, OnFailure);
        check("crash dialog: reentrant and subsequent errors do not open new dialogs",
            shown == 1 && failures == 0);

        dialog = new FatalErrorDialog();
        shown = 0;
        Parallel.For(0, 32, _ => dialog.ShowOnce(Show, OnFailure));
        check("crash dialog: concurrent callers get a single attempt", shown == 1 && failures == 0);

        dialog = new FatalErrorDialog();
        shown = 0;
        var brokenDialog = new InvalidOperationException("test dialog failure");
        Exception? reported = null;
        dialog.ShowOnce(() => { Show(); throw brokenDialog; }, error => reported = error);
        dialog.ShowOnce(Show, OnFailure);
        check("crash dialog: display failure is reported without retry",
            shown == 1 && ReferenceEquals(reported, brokenDialog) && failures == 0);
    }
}
