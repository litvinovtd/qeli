namespace QeliWin;

internal sealed class FatalErrorDialog
{
    private int _attempted;

    internal void ShowOnce(Action show, Action<Exception> onFailure)
    {
        // A modal WPF dialog pumps messages and can re-enter the crash handler.
        // Claim the attempt before opening it and never retry in this process.
        if (Interlocked.Exchange(ref _attempted, 1) != 0)
            return;

        try { show(); }
        catch (Exception error) { onFailure(error); }
    }
}
