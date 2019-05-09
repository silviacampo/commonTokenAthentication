/* To test in Fiddler:
Get http://localhost:8086/token/api/test
Header:
User-Agent: Fiddler
Authorization: bearer eyJhbGciOiJSUzI1NiIs...
*/
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace token.Controllers
{
	public class TestController : Controller
	{
		/// <summary>
		/// Get Something
		/// </summary>
		/// <response code="200">If it's ok</response>
		/// <response code="403">You do not have necessary permissions for the resource</response> 
		[Authorize(AuthenticationSchemes =
	JwtBearerDefaults.AuthenticationScheme), HttpGet("~/api/test")]

		[Produces("application/json")]
		[ProducesResponseType(200)]
		[ProducesResponseType(403)]
		public IActionResult GetMessage()
		{
			return Json(new
			{
				User.Identity.Name
			});
		}
	}
}
