# Windows PowerShell with the .NET Framework Open XML SDK 2.x.
# Run with -OpenXmlDll pointing to DocumentFormat.OpenXml.dll.
param(
    [Parameter(Mandatory)]
    [string]$OpenXmlDll
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName WindowsBase
[void][Reflection.Assembly]::LoadFrom((Resolve-Path -LiteralPath $OpenXmlDll).Path)
$path = Join-Path $PSScriptRoot '../../docs/verification/meet-m0-corpus/m0corpus-pptx-reference20.pptx'
$doc = [DocumentFormat.OpenXml.Packaging.PresentationDocument]::Open($path, $false)
try {
    $validator = [DocumentFormat.OpenXml.Validation.OpenXmlValidator]::new()
    $errors = @($validator.Validate($doc))
    if ($errors.Count) {
        throw (($errors | ForEach-Object { "$($_.Part.Uri) $($_.Path.XPath) $($_.Description)" }) -join "`n")
    }

    # Schema validation alone permits missing notes and an empty layout list.
    $pres = $doc.PresentationPart
    $master = $pres.GetPartById($pres.Presentation.SlideMasterIdList.FirstChild.RelationshipId.Value)
    $layout = $master.GetPartById($master.SlideMaster.SlideLayoutIdList.FirstChild.RelationshipId.Value)
    $notesMaster = $pres.GetPartById($pres.Presentation.NotesMasterIdList.FirstChild.Id.Value)
    if (!$master.ThemePart -or !$notesMaster.ThemePart -or $layout.SlideMasterPart -ne $master) {
        throw 'Broken theme or master relationship'
    }
    $ids = $pres.Presentation.SlideIdList.ChildElements
    if ($ids.Count -ne 20) { throw 'Expected 20 slides' }
    $text = foreach ($id in $ids) {
        $slide = $pres.GetPartById($id.RelationshipId.Value)
        $notes = $slide.NotesSlidePart
        if ($slide.SlideLayoutPart -ne $layout -or $notes.SlidePart -ne $slide -or
            $notes.NotesMasterPart -ne $notesMaster) {
            throw "Broken layout or notes relationship for slide $($id.Id)"
        }
        $body = $notes.NotesSlide.CommonSlideData.ShapeTree.ChildElements |
            Where-Object { $_.NonVisualShapeProperties.ApplicationNonVisualDrawingProperties.PlaceholderShape.Type.Value -eq 'Body' }
        if (!$body.TextBody.InnerText) { throw "Missing speaker notes for slide $($id.Id)" }
        $slide.Slide.CommonSlideData.ShapeTree.ChildElements | ForEach-Object {
            if ($_.TextBody) { $_.TextBody.InnerText }
        }
        $body.TextBody.InnerText
    }
    # Original title, body and speaker note per slide in presentation order.
    $stream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes(($text -join "`n")))
    try {
        $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        if ($hash -ne '07650B55FF5461D6D640E146DD2B51BA718A699F52588666C5AB5220D9FA6C41') {
            throw 'Slide text or speaker notes changed'
        }
    } finally {
        $stream.Dispose()
    }
    'M0 PPTX passed schema validation and preserved all 20 slides and notes.'
} finally {
    $doc.Dispose()
}
