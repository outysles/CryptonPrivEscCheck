using System.Xml;

namespace Crypton.PrivEscCheck.Core;

public sealed record TaskAction(string Kind, string Command, string Arguments);

public sealed class TaskInfo
{
    public string Path { get; set; } = "";
    public string? Author { get; set; }
    public DateTime? Date { get; set; }
    public bool Hidden { get; set; }
    public bool Enabled { get; set; } = true;
    public string? RunAs { get; set; }
    public string? RunLevel { get; set; }
    public List<string> Triggers { get; } = new();
    public List<TaskAction> Actions { get; } = new();
}

/// <summary>Görev Zamanlayıcı XML'ini güvenli biçimde (DTD kapalı, dış çözümleyici yok) ayrıştırır.</summary>
public static class TaskXmlParser
{
    public static TaskInfo Parse(string xml, string taskPath)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000 };
        var doc = new XmlDocument { XmlResolver = null };
        using (var sr = new StringReader(xml))
        using (var xr = XmlReader.Create(sr, settings))
            doc.Load(xr);

        var t = new TaskInfo { Path = taskPath };
        var root = doc.DocumentElement ?? throw new FormatException("Görev XML'i boş.");
        var reg = Child(root, "RegistrationInfo");
        t.Author = Text(Child(reg, "Author"));
        if (DateTime.TryParse(Text(Child(reg, "Date")), System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeLocal, out var d)) t.Date = d;

        var settingsEl = Child(root, "Settings");
        t.Hidden = Bool(Text(Child(settingsEl, "Hidden")), false);
        t.Enabled = Bool(Text(Child(settingsEl, "Enabled")), true);

        var principal = Child(Child(root, "Principals"), "Principal");
        t.RunAs = Text(Child(principal, "UserId")) ?? Text(Child(principal, "GroupId"));
        t.RunLevel = Text(Child(principal, "RunLevel"));

        var triggers = Child(root, "Triggers");
        if (triggers != null)
            foreach (XmlNode n in triggers.ChildNodes)
                if (n is XmlElement e) t.Triggers.Add(e.LocalName);

        var actions = Child(root, "Actions");
        if (actions != null)
            foreach (XmlNode n in actions.ChildNodes)
            {
                if (n is not XmlElement e) continue;
                if (e.LocalName == "Exec")
                    t.Actions.Add(new TaskAction("Exec", Text(Child(e, "Command")) ?? "", Text(Child(e, "Arguments")) ?? ""));
                else if (e.LocalName == "ComHandler")
                    t.Actions.Add(new TaskAction("ComHandler", Text(Child(e, "ClassId")) ?? "", Text(Child(e, "Data")) ?? ""));
                else
                    t.Actions.Add(new TaskAction(e.LocalName, "", ""));
            }
        return t;
    }

    private static XmlElement? Child(XmlElement? parent, string localName)
    {
        if (parent == null) return null;
        foreach (XmlNode n in parent.ChildNodes)
            if (n is XmlElement e && e.LocalName == localName) return e;
        return null;
    }

    private static string? Text(XmlElement? e)
    {
        var s = e?.InnerText.Trim();
        return string.IsNullOrEmpty(s) ? null : s;
    }

    private static bool Bool(string? s, bool def) => s == null ? def : s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1";
}
