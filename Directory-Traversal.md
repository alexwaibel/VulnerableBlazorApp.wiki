# Introduction
Directory traversal (aka path traversal) vulnerabilities occur where improperly validated user input is used in the construction of a filesystem path. This can enable an attacker to access arbitrary files on the host.

# Useful Resources
- [PortSwigger write-up](https://portswigger.net/web-security/file-path-traversal)
- [Security considerations](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/static-files?view=aspnetcore-8.0#security-considerations-for-static-files) when serving static files in .NET

# Write-up
Once you've started the application, navigate to the `/image-preview` endpoint. Here you'll see an image preview.

## Good example
The image shown is not itself vulnerable to path traversal attacks. It serves the image using a hard-coded path to a file in the web root

```cshtml
<img src="~/images/hardhat.jpg" class="img-fluid" alt="Protective equipment" />
```

Which has been enabled using the [UseStaticFiles](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.builder.staticfileextensions.usestaticfiles) method in Program.cs.

```csharp
app.UseStaticFiles();
```

## Bad example
However, this page expose a parameter `UnvalidatedFileName` which can be used to specify another file name. Try `/image-preview?UnvalidatedFileName=danger.jpg` for example and you should see another image from the web root.

![New image of danger sign displayed](https://github.com/alexwaibel/VulnerableBlazorApp/assets/7026879/467ef593-b669-4501-bfb0-bc442d713652)


This alone is fine, the web root is intended to be public, but this file name is blindly combined with a known file path using [Path.Combine](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-8.0), which is a common source of directory traversal attacks. You can add a relative path to the file name and access any file on the host. 

```csharp
return FetchImageDataURLFromPath(Path.Combine([System.IO.Directory.GetCurrentDirectory(), "wwwroot", "images", fileName]));
```

Try `/image-preview?UnvalidatedFileName=../../.gitignore` for example and you should see the contents of this project's `.gitignore`.

![.gitignore file contents shown decoded in Burp Suite proxy view](https://github.com/alexwaibel/VulnerableBlazorApp/assets/7026879/59e826af-484b-4506-a7bf-c6f4ff20bde1)

This example also highlights that properties using [model binding on GET requests](https://learn.microsoft.com/en-us/aspnet/core/mvc/models/model-binding?view=aspnetcore-8.0#model-binding-for-http-get-requests) become a vector for user input and must be validated.

## Mitigation
If possible, it is best to avoid passing user-supplied strings to filesystem APIs. First, consider if you can rewrite your feature in a safer way. If passing user-supplied strings to a filesystem API can't be avoided, it's recommended to both:

- Validate the user input before it is used
  - Ideally comparing against an allowlist
  - Otherwise, verifying input doesn't contain any unexpected characters
    - Be careful of clever encodings (such as double URL encoding escape sequences), which can often trivially bypass such validation
    - In .NET [Path.GetInvalidFileNameChars](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.getinvalidpathchars?view=net-8.0) will attempt to identify invalid path characters, but as the remark section states the set of dangerous characters can very widely by file system.
- Combine the validated user input string with the filename input using a filesystem API, and then verify the result path matches your expectation.

### Validate against allow-list
The application exposes a parameter `AllowlistedFileName` which mitigates these path traversals by comparing the input to an allow-list and only permitting known good values. For instance you may request `/image-preview?AllowlistedFileName=hardhat.jpg`

![Duplicate hard had photo shown](https://github.com/alexwaibel/VulnerableBlazorApp/assets/7026879/cac399ca-46bf-480f-9052-03f93460b40e)


But there is no data returned if you request `/image-preview?AllowlistedFileName=danger.jpg` or `/image-preview?AllowlistedFileName=../../.gitignore`

![screen with one hardhat image, source on second image tag is empty](https://github.com/alexwaibel/VulnerableBlazorApp/assets/7026879/8f7dc40a-08d9-4b9b-b646-63660329380b)


### Path and extension validation
The application also exposes a `FileName` parameter on this route, which uses simple filesystem APIs to try to remove path characters and validate the extension and path are as expected. This catches and prevents many traversal strings, but it may still be possible for a cleverly encoded payload to slip through.

```csharp
var sanitizedFileName = Path.GetFileName(fileName);
var expectedPath = Path.Combine([System.IO.Directory.GetCurrentDirectory(), "wwwroot", "images"]);
var expectedExtension = ".jpg";
var fullPath = Path.Combine(expectedPath, sanitizedFileName);
return Path.GetDirectoryName(fullPath) == expectedPath && Path.GetExtension(fullPath) == expectedExtension ? FetchImageDataURLFromPath(fullPath) : "";
```