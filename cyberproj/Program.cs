using cyberproj.Data;
using cyberproj.Security;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// Moduł 2 i 3: konfiguracja CAPTCHA, Canarytokens i dziennika bezpieczeństwa (klucze produkcyjne w user-secrets)
builder.Services.Configure<CaptchaOptions>(builder.Configuration.GetSection("Captcha"));
builder.Services.Configure<CanaryOptions>(builder.Configuration.GetSection("Canary"));
builder.Services.Configure<SecurityAuditOptions>(builder.Configuration.GetSection("SecurityAudit"));
builder.Services.AddHttpClient<CaptchaService>(c => c.Timeout = TimeSpan.FromSeconds(5));
builder.Services.AddHttpClient();
builder.Services.AddSingleton<CanaryService>();
builder.Services.AddSingleton<SecurityAuditFileStore>();
builder.Services.AddScoped<ThrottleService>();
builder.Services.AddScoped<SecurityLog>();

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseSqlite(builder.Configuration.GetConnectionString("Default") ?? "Data Source=app.db"));

// CSRF: każdy POST/PUT/DELETE wymaga tokenu antyforgery
builder.Services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.LoginPath = "/Account/Login";
        o.Cookie.Name = "cyberproj.auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Strict;
        o.ExpireTimeSpan = TimeSpan.FromHours(12);   // górny limit; faktyczną bezczynność pilnuje SessionMiddleware
        o.SlidingExpiration = false;
        // Brak uprawnień => prawdziwy status 403 + zapis zdarzenia AccessDenied w dzienniku bezpieczeństwa
        o.Events.OnRedirectToAccessDenied = async ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            var log = ctx.HttpContext.RequestServices.GetRequiredService<SecurityLog>();
            await log.LogAsync(
                SecurityEventTypes.AccessDenied,
                ctx.HttpContext.User.Identity?.Name,
                ctx.HttpContext.ClientIp(),
                $"Odmowa dostępu (HTTP 403) do {ctx.Request.Method} {ctx.Request.Path} (rola: {ctx.HttpContext.User.RoleName() ?? "-"}).",
                SecurityEventResults.Failure);
        };
    });

builder.Services.AddAuthorization(o =>
{
    // Domyślnie wszystko wymaga zalogowania (poza [AllowAnonymous])
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();

    // Jedna polityka na każde uprawnienie RBAC
    foreach (var permission in Permissions.All)
    {
        var p = permission;
        o.AddPolicy(p, policy => policy
            .RequireAuthenticatedUser()
            .RequireAssertion(ctx => ctx.User.Can(p)));
    }
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    DbSeeder.Seed(scope.ServiceProvider.GetRequiredService<AppDbContext>(), app.Environment);
}

var captchaCfg = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<CaptchaOptions>>().Value;
if (captchaCfg.SiteKey.StartsWith("1x0000", StringComparison.Ordinal))
    app.Logger.LogWarning("CAPTCHA działa na kluczach TESTOWYCH (zawsze przepuszczają). Ustaw prawdziwe klucze w user-secrets.");

var canaryCfg = app.Services.GetRequiredService<Microsoft.Extensions.Options.IOptions<CanaryOptions>>().Value;
if (canaryCfg.WebhookSecret == "dev-canary-webhook-secret")
    app.Logger.LogWarning("Webhook Canarytokens używa domyślnego sekretu DEWELOPERSKIEGO. W produkcji ustaw Canary:WebhookSecret w user-secrets.");

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error/500");
    app.UseHsts();
}

app.UseStatusCodePagesWithReExecute("/Error/{0}");
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseMiddleware<SessionMiddleware>();
app.UseAuthorization();

app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();
