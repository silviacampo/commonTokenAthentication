using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Validation;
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
			services.AddMvc().SetCompatibilityVersion(CompatibilityVersion.Version_2_1);

			services.AddDbContext<ApplicationDbContext>(options =>
			{
				// Configure the context to use an in-memory store.
				options.UseMySql(Configuration.GetConnectionString("DefaultConnection"));
				// Register the entity sets needed by OpenIddict.
				// Note: use the generic overload if you need
				// to replace the default OpenIddict entities.
				options.UseOpenIddict();
			});

			services.AddIdentity<ApplicationUser, IdentityRole>(options => {
				options.Password.RequireDigit = false;
				options.Password.RequiredLength = 6;
				options.Password.RequireNonAlphanumeric = false;
				options.Password.RequireUppercase = false;
				options.Password.RequireLowercase = false;
				options.Stores.MaxLengthForKeys = 128;
			})
			.AddEntityFrameworkStores<ApplicationDbContext>()
			.AddDefaultUI()
			.AddDefaultTokenProviders();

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
				options.EnableTokenEndpoint("/connect/token");
				// Enable the password flow.
				options.AllowPasswordFlow();
				// Accept anonymous clients (i.e clients that don't send a client_id).
				options.AcceptAnonymousClients();
				// During development, you can disable the HTTPS requirement.
				options.DisableHttpsRequirement();
				})
				// Register the OpenIddict validation handler.
				// Note: the OpenIddict validation handler is only compatible with the
				// default token format or with reference tokens and cannot be used with
				// JWT tokens. For JWT tokens, use the Microsoft JWT bearer handler.
				.AddValidation();
			services.AddAuthentication(options =>
			{
				options.DefaultScheme = OpenIddictValidationDefaults.AuthenticationScheme;
			});

			//https://www.c-sharpcorner.com/article/test-your-asp-net-core-web-api-with-swagger/
			services.AddSwaggerGen(c =>
			{
				c.SwaggerDoc("v2.0", new Info { Title = "Token Authentication", Version = "2.0" });
				c.OperationFilter<CustomContentType>();
				c.IncludeXmlComments(System.IO.Path.Combine(AppContext.BaseDirectory, "SwaggerDemo.xml"));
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
