def render(console, err_console, tbl, item, creds, exc, safe_markup, _format_untrusted_markup):
    # ruleid: sentinel-gmail-unescaped-rich-markup
    console.print(f"Subject: {item.subject}")

    # ruleid: sentinel-gmail-unescaped-rich-markup
    tbl.add_row("From", item.sender)

    # ruleid: sentinel-gmail-unescaped-rich-markup
    err_console.print(f"[red]{exc}[/]")

    # ok: sentinel-gmail-unescaped-rich-markup
    console.print(f"Subject: {_format_untrusted_markup(item.subject, defang=True)}")

    # ok: sentinel-gmail-unescaped-rich-markup
    tbl.add_row("Account", safe_markup(creds.email, defang=False))

    # ok: sentinel-gmail-unescaped-rich-markup
    err_console.print(f"[red]{safe_markup(exc, defang=False)}[/]")
