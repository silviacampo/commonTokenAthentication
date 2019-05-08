using AspNet.Security.OpenIdConnect.Extensions;
using AspNet.Security.OpenIdConnect.Primitives;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace token.Controllers
{
	public class TestController : Controller
	{
		[Authorize, HttpGet("~/api/test")]
		public IActionResult GetMessage()
		{
			return Json(new
			{
				Subject = User.GetClaim(OpenIdConnectConstants.Claims.Subject),
				User.Identity.Name
			});
		}
	}
}
