rule Malicious_file
{
    strings:
        $a = "malicious"
        $b = /powershell.*download/
    condition:
        any of them
}
