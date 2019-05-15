using System;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AspNet.Security.OpenIdConnect.Primitives;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Validation;
using Swashbuckle.AspNetCore.Filters;
using Swashbuckle.AspNetCore.Swagger;
using TokenAuthenticationService;
using TokenAuthenticationService.Data;
using TokenAuthenticationService.Models;

namespace token
{
	public class Startup
	{
		public Startup(IConfiguration configuration)
		{
			Configuration = configuration;
		}

		public IConfiguration Configuration { get; }

		// This method gets called by the runtime. Use this method to add services to the container.
		public void ConfigureServices(IServiceCollection services)
		{
			services.AddIdentity<ApplicationUser, IdentityRole>(options => {
				options.Password.RequireDigit = false;
				options.Password.RequiredLength = 6;
				options.Password.RequireNonAlphanumeric = false;
				options.Password.RequireUppercase = false;
				options.Password.RequireLowercase = false;
				options.Stores.MaxLengthForKeys = 128;
			})
			.AddEntityFrameworkStores<ApplicationDbContext>()
			.AddDefaultTokenProviders();

			// Configure using a sub-section of the appsettings.json file.
			services.Configure<TokenDomainOptions>(Configuration.GetSection("TokenDomain"));

			services.AddMvc().SetCompatibilityVersion(CompatibilityVersion.Version_2_1);

			//https://www.c-sharpcorner.com/article/test-your-asp-net-core-web-api-with-swagger/
			services.AddSwaggerGen(c =>
			{
				c.SwaggerDoc("v2.0", new Info { Title = "Token Authentication", Version = "2.0" });
				c.OperationFilter<CustomContentType>();
				c.IncludeXmlComments(System.IO.Path.Combine(AppContext.BaseDirectory, "SwaggerDemo.xml"));

				c.AddSecurityDefinition("oauth2", new ApiKeyScheme
				{
					Description = "Standard Authorization header using the Bearer scheme. Example: \"bearer {token}\"",
					In = "header",
					Name = "Authorization",
					Type = "apiKey"
				});
				//c.OperationFilter<SecurityRequirementsOperationFilter>();

			});

			services.AddDbContext<ApplicationDbContext>(options =>
			{
				options.UseMySql(Configuration.GetConnectionString("DefaultConnection"));
				// Register the entity sets needed by OpenIddict.
				// Note: use the generic overload if you need
				// to replace the default OpenIddict entities.
				options.UseOpenIddict();
			});

			services.AddOpenIddict()
				// Register the OpenIddict core services.
				.AddCore(options =>
				{
					// Configure OpenIddict to use the EF Core stores/models.
					options.UseEntityFrameworkCore()
							   .UseDbContext<ApplicationDbContext>();
				})
				// Register the OpenIddict server handler.
				.AddServer(options =>
				{
					// Register the ASP.NET Core MVC services used by OpenIddict.
					// Note: if you don't call this method, you won't be able to
					// bind OpenIdConnectRequest or OpenIdConnectResponse parameters.
					options.UseMvc();
					// Enable the token endpoint.
					options.EnableTokenEndpoint("/auth");
					options.UseJsonWebTokens();
					// Enable the password flow.
					options.AllowPasswordFlow();
					// Accept anonymous clients (i.e clients that don't send a client_id).
					options.AcceptAnonymousClients();
					// During development, you can disable the HTTPS requirement.
					options.DisableHttpsRequirement();
					//In a real-world scenario, the certificate would more likely be loaded from the authentication server’s certificate store, in which case a different overload of AddSigningCertificate would be used (one which takes the cert’s thumbprint and store name/location).
					//If you need a self-signed certificate for testing purposes, one can be produced with the makecert and pvk2pfx command line tools (which should be on the path in a Visual Studio Developer Command prompt).
					//makecert - n "CN=AuthSample" - a sha256 - sv AuthSample.pvk - r AuthSample.cer This will create a new self- signed test certificate with its public key in AuthSample.cer and it’s private key in AuthSample.pvk. Run as admin
					//   pvk2pfx -pvk AuthSample.pvk -spc AuthSample.cer -pfx AuthSample.pfx -pi[A password] This will combine the pvk and cer files into a single pfx file containing both the public and private keys for the certificate(protected by a password).
					//This pfx file is what needs to be loaded by OpenIddict(since the private key is necessary to sign tokens). Note that this private key(and any files containing it) must be kept secure.
					//https://s3.amazonaws.com/pluralsight-free/keith-brown/samples/SelfCert.zip
					var jwtSigningCert = new X509Certificate2("AuthCertificate.pfx", "123456");
					options.AddSigningCertificate(jwtSigningCert);
					//options.AddEphemeralSigningKey();
					options.SetAccessTokenLifetime(new TimeSpan(24, 0, 0)); //24h

				})
				// Register the OpenIddict validation handler.
				// Note: the OpenIddict validation handler is only compatible with the
				// default token format or with reference tokens and cannot be used with
				// JWT tokens. For JWT tokens, use the Microsoft JWT bearer handler.
				//.AddValidation();
				;

			services.Configure<IdentityOptions>(options =>
			{
				options.ClaimsIdentity.UserNameClaimType = OpenIdConnectConstants.Claims.Name;
				options.ClaimsIdentity.UserIdClaimType = OpenIdConnectConstants.Claims.Subject;
				options.ClaimsIdentity.RoleClaimType = OpenIdConnectConstants.Claims.Role;
			});

			services.AddAuthentication(options =>
			{
				options.DefaultScheme = OpenIddictValidationDefaults.AuthenticationScheme;
			})
			.AddCookie(options => {
				options.LoginPath = "/Account/Unauthorized/";
				options.AccessDeniedPath = "/Account/Forbidden/";
			})
		.AddJwtBearer(options => {
			options.RequireHttpsMetadata = false;
			options.Audience = Configuration.GetSection("TokenDomain:Consumer").Value; //this server
			options.Authority = Configuration.GetSection("TokenDomain:Issuer").Value; //authentication server
		});

		}

		// This method gets called by the runtime. Use this method to configure the HTTP request pipeline.
		public void Configure(IApplicationBuilder app, IHostingEnvironment env)
		{
			//always the first
			PathString pathbase = new PathString("/token");
			app.UsePathBase(pathbase);

			if (env.IsDevelopment())
			{
				app.UseDeveloperExceptionPage();
			}
			else
			{
				app.UseHsts();
			}

			app.UseAuthentication();

			app.UseSwagger();
			app.UseSwaggerUI(c =>
			{
				c.SwaggerEndpoint("/token/swagger/v2.0/swagger.json", "Token Authentication (V 2.0)");
			});

			app.UseHttpsRedirection();
			app.UseMvc();
		}
	}
}
