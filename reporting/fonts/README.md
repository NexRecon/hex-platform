The local deployment uses Tahoma from this Windows host for Arabic PDF shaping.
The binary is ignored by Git. Do not redistribute it with the project.
Before building on this same licensed host:

    Copy-Item C:\Windows\Fonts\tahoma.ttf reporting\fonts\tahoma.ttf

On other hosts, provide a suitably licensed Arabic Unicode TTF and configure REPORT_FONT.
