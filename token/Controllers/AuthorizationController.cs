// https://kevinchalet.com/2017/01/30/implementing-simple-token-authentication-in-aspnet-core-with-openiddict/

using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using AspNet.Security.OpenIdConnect.Extensions;
using AspNet.Security.OpenIdConnect.Primitives;
using AspNet.Security.OpenIdConnect.Server;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using TokenAuthenticationService;
using TokenAuthenticationService.Models;
using TokenAuthenticationService.Models.ManageViewModels;

namespace token.Controllers
{
	/// <summary>
	/// Controller providing auth services
	/// </summary>
	public class AuthorizationController : Controller
	{
		private readonly SignInManager<ApplicationUser> _signInManager;
		private readonly UserManager<ApplicationUser> _userManager;
		private readonly IOptions<IdentityOptions> _identityOptions;
		private readonly TokenDomainOptions _domainOptions;

		/// <summary>
		/// Controller providing api services
		/// </summary>
		/// <param name="identityOptions"></param>
		/// <param name="signInManager"></param>
		/// <param name="userManager"></param>
		/// <param name="domainOptions"></param>
		public AuthorizationController(
	IOptions<IdentityOptions> identityOptions,
	SignInManager<ApplicationUser> signInManager,
	UserManager<ApplicationUser> userManager,
	IOptions<TokenDomainOptions> domainOptions)
		{
			_identityOptions = identityOptions;
			_signInManager = signInManager;
			_userManager = userManager;
			_domainOptions = domainOptions.Value;
		}

		/// <summary>
		/// Token giver
		/// </summary>
		/// <param name="request">Request fields</param> 
		/// <response code="400">If information is wrong</response> 
		[HttpPost("~/auth"), Produces("application/json")]
		public async Task<IActionResult> AuthPost(OpenIdConnectRequest request)
		{
			if (request.IsPasswordGrantType())
			{
				// Validate the user credentials.
				// Note: to mitigate brute force attacks, you SHOULD strongly consider
				// applying a key derivation function like PBKDF2 to slow down
				// the password validation process. You SHOULD also consider
				// using a time-constant comparer to prevent timing attacks.
				var user = await _userManager.FindByNameAsync(request.Username);
				if (user == null)
				{
					// Return bad request if the user doesn't exist
					return BadRequest(new OpenIdConnectResponse
					{
						Error = OpenIdConnectConstants.Errors.InvalidGrant,
						ErrorDescription = "Invalid username or password"
					});
				}

				// Check that the user can sign in and is not locked out.
				// If two-factor authentication is supported, it would also be appropriate to check that 2FA is enabled for the user
				if (!await _signInManager.CanSignInAsync(user) || (_userManager.SupportsUserLockout && await _userManager.IsLockedOutAsync(user)))
				{
					// Return bad request is the user can't sign in
					return BadRequest(new OpenIdConnectResponse
					{
						Error = OpenIdConnectConstants.Errors.InvalidGrant,
						ErrorDescription = "The specified user cannot sign in."
					});
				}

				if (!await _userManager.CheckPasswordAsync(user, request.Password))
				{
					// Return bad request if the password is invalid
					return BadRequest(new OpenIdConnectResponse
					{
						Error = OpenIdConnectConstants.Errors.InvalidGrant,
						ErrorDescription = "Invalid username or password"
					});
				}

				// The user is now validated, so reset lockout counts, if necessary
				if (_userManager.SupportsUserLockout)
				{
					await _userManager.ResetAccessFailedCountAsync(user);
				}

				var principal = await _signInManager.CreateUserPrincipalAsync(user);
				// Claims will not be associated with specific destinations by default, so we must indicate whether they should
				// be included or not in access and identity tokens.
				foreach (var claim in principal.Claims)
				{
					// For this sample, just include all claims in all token types.
					// In reality, claims' destinations would probably differ by token type and depending on the scopes requested.
					claim.SetDestinations(OpenIdConnectConstants.Destinations.AccessToken, OpenIdConnectConstants.Destinations.IdentityToken);
				}
				// Create a new authentication ticket for the user's principal
				var ticket = new AuthenticationTicket(
					principal,
					new AuthenticationProperties(),
					OpenIdConnectServerDefaults.AuthenticationScheme);
				// Include resources and scopes, as appropriate
				var scope = new[]
				{
		OpenIdConnectConstants.Scopes.OpenId,
		OpenIdConnectConstants.Scopes.Email,
		OpenIdConnectConstants.Scopes.Profile,
		OpenIdConnectConstants.Scopes.OfflineAccess,
		OpenIddictConstants.Scopes.Roles
	}.Intersect(request.GetScopes());

				ticket.SetResources(_domainOptions.Consumer); //application server
				ticket.SetScopes(scope);
				// Sign in the user
				return SignIn(ticket.Principal, ticket.Properties, ticket.AuthenticationScheme);


				//// Create a new ClaimsIdentity holding the user identity.
				//var identity = new ClaimsIdentity(
				//	OpenIddictServerDefaults.AuthenticationScheme,
				//	OpenIdConnectConstants.Claims.Name,
				//	OpenIdConnectConstants.Claims.Role);
				//// Add a "sub" claim containing the user identifier, and attach
				//// the "access_token" destination to allow OpenIddict to store it
				//// in the access token, so it can be retrieved from your controllers.
				//identity.AddClaim(OpenIdConnectConstants.Claims.Subject,
				//	"71346D62-9BA5-4B6D-9ECA-755574D628D8",
				//	OpenIdConnectConstants.Destinations.AccessToken);
				//identity.AddClaim(OpenIdConnectConstants.Claims.Name, request.Username,
				//	OpenIdConnectConstants.Destinations.AccessToken);
				//// ... add other claims, if necessary.
				//var principal = new ClaimsPrincipal(identity);
				//// Ask OpenIddict to generate a new token and return an OAuth2 token response.
				//return SignIn(principal, OpenIddictServerDefaults.AuthenticationScheme);
			}
			// Return bad request if the request is not for password grant type
			return BadRequest(new OpenIdConnectResponse
			{
				Error = OpenIdConnectConstants.Errors.UnsupportedGrantType,
				ErrorDescription = "The specified grant type is not supported."
			});
		}

		/// <summary>
		/// Register
		/// </summary>
		/// <param name="model">Register fields</param> 
		/// <response code="204">If it's ok</response>
		/// <response code="400">If information is wrong</response> 
		[HttpPost("~/register")]
		//[Produces("application/json")]
		[ProducesResponseType(204)]
		[ProducesResponseType(400)]
		public async Task<IActionResult> Register([FromBody]RegisterViewModel model)
		{
			if (ModelState.IsValid)
			{
				var user = new ApplicationUser { UserName = model.Email, Email = model.Email };
				var result = await _userManager.CreateAsync(user, model.Password);
				if (!result.Succeeded)
				{
					foreach (var error in result.Errors)
					{
						ModelState.AddModelError(string.Empty, error.Description);
					}
					return new BadRequestObjectResult(ModelState);
				}
				return new NoContentResult();
			}
			return new BadRequestObjectResult(ModelState);
		}

		/// <summary>
		/// Change password
		/// </summary>
		/// <param name="model">Change password fields</param> 
		/// <response code="204">If it's ok</response>
		/// <response code="400">If information is wrong</response> 
		[HttpPost("~/changepsw")]
		//[Produces("application/json")]
		[ProducesResponseType(204)]
		[ProducesResponseType(400)]
		public async Task<IActionResult> ChangePassword([FromBody]ChangePasswordViewModel model)
		{
			if (ModelState.IsValid)
			{
				var user = await _userManager.FindByEmailAsync(model.Email);
				var result = await _userManager.ChangePasswordAsync(user, model.OldPassword, model.NewPassword);
				if (!result.Succeeded)
				{
					foreach (var error in result.Errors)
					{
						ModelState.AddModelError(string.Empty, error.Description);
					}
					return new BadRequestObjectResult(ModelState);
				}
				return new NoContentResult();

			}
			return new BadRequestObjectResult(ModelState);
		}

	}
}
