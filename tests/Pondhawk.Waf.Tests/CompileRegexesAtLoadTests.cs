using Microsoft.Extensions.Logging.Abstractions;
using Pondhawk.Waf.AspNetCore;
using Pondhawk.Waf.Operators;
using Pondhawk.Waf.SecLang;

namespace Pondhawk.Waf.Tests;

/// <summary>
/// CompileRegexesAtLoad false builds each @rx regex on its first use, so a regex that traffic never reaches takes no
/// memory (#36). Each test uses its own pattern: regexes are shared in the process.
/// </summary>
public sealed class CompileRegexesAtLoadTests
{
    private static string Unique() => "lazy" + Guid.NewGuid().ToString("N");

    private static (WafEngine Waf, RxOperator Rx) Build(string word, bool atLoad)
    {
        var builder = new WafBuilder { CompileRegexesAtLoad = atLoad };
        builder.AddDirectives($"""
            SecRuleEngine On
            SecRule ARGS:q "@rx ^{word}\d+$" "id:1,phase:1,deny,status:403,log"
            """);
        var waf = builder.Build();
        return (waf, (RxOperator)waf.Rules.Single(r => r.Id == 1).Operator!);
    }

    [Fact]
    public async Task ByDefaultEveryRegexIsBuiltAtLoad()
    {
        Assert.True(new WafBuilder().CompileRegexesAtLoad);
        var (waf, rx) = Build(Unique(), atLoad: true);
        await waf.Compiled;
        Assert.True(rx.DeferredRegex.IsValueCreated);
    }

    [Fact]
    public void ARegexIsBuiltOnItsFirstUse()
    {
        var word = Unique();
        var (waf, rx) = Build(word, atLoad: false);
        Assert.True(waf.Compiled.IsCompleted);
        Assert.False(rx.DeferredRegex.IsValueCreated);

        using var tx = waf.NewTransaction();
        tx.ProcessConnection("10.0.0.1", 5555, "10.0.0.2", 443);
        tx.ProcessUri($"/?q={word}42", "GET", "HTTP/1.1");
        tx.AddRequestHeader("Host", "localhost");
        Assert.Equal(1, tx.ProcessRequestHeaders()?.RuleId);
        Assert.True(rx.DeferredRegex.IsValueCreated);
    }

    [Fact]
    public void AnInvalidPatternIsRefusedAtLoad()
    {
        var builder = new WafBuilder { CompileRegexesAtLoad = false };
        Assert.Throws<SecLangException>(() => builder.AddDirectives($"""SecRule ARGS "@rx {Unique()}(" "id:1,phase:1,pass,nolog" """));
    }

    [Fact]
    public void TheOptionReachesTheBuilder()
    {
        var word = Unique();
        var waf = WafServiceCollectionExtensions.CreateEngine(new WafOptions
        {
            UseCoreRuleSet = false,
            CompileRegexesAtLoad = false,
            WarmUp = false,
            Directives = $"""SecRule ARGS:q "@rx ^{word}\d+$" "id:1,phase:1,deny,status:403,log" """,
        }, NullLoggerFactory.Instance);
        var rx = (RxOperator)waf.Rules.Single(r => r.Id == 1).Operator!;
        Assert.True(waf.Compiled.IsCompleted);
        Assert.False(rx.DeferredRegex.IsValueCreated);
    }

    [Fact]
    public async Task TheRegexOfARemovedRuleIsNotBuilt()
    {
        // Removing rules must lower memory (#36): only the regexes of the rules the engine keeps are built at load.
        var kept = Unique();
        var removed = Unique();
        var builder = new WafBuilder();
        builder.AddDirectives($"""
            SecRule ARGS "@rx ^{kept}$" "id:1,phase:1,pass,nolog"
            SecRule ARGS "@rx ^{removed}$" "id:2,phase:1,pass,nolog"
            SecRuleRemoveById 2
            """);
        var cache = new RegexCache();
        var waf = builder.Build();
        await waf.Compiled;
        Assert.True(((RxOperator)waf.Rules.Single(r => r.Id == 1).Operator!).DeferredRegex.IsValueCreated);
        Assert.False(cache.GetDeferred("^" + removed + "$").IsValueCreated);
    }
}
