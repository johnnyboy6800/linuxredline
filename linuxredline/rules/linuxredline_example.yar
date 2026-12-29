rule LinuxRedline_Sample_Marker
{
    meta:
        author = "LinuxRedline"
        description = "Regra de exemplo funcional. Substitua por firmes YARA reais e valide sempre no ambiente forense."
        severity = "info"
        reference = "local-example"
        purpose = "demonstration"

    strings:
        $marker = "LINUXREDLINE_SCAN_MARKER" ascii wide

    condition:
        $marker
}