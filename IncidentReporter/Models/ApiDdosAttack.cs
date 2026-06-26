namespace IncidentReporter.Models;

public class ApiDdosAttack
{
    public int Id { get; set; }
    public string IP { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string IncidentName { get; set; } = string.Empty;
    public DateTime DateTime { get; set; }
}
