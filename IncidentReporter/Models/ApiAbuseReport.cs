namespace IncidentReporter.Models;

public class ApiAbuseReport
{
    public int Id { get; set; }
    public string IncidentId { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string IsLagging { get; set; } = string.Empty;
    public string OtherBrowser { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
}
