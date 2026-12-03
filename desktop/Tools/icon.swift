import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let output = URL(fileURLWithPath:CommandLine.arguments[1])
for size in [16,32,64,128,256,512,1024] {
    let ctx = CGContext(data:nil, width:size, height:size, bitsPerComponent:8, bytesPerRow:0,
                        space:CGColorSpaceCreateDeviceRGB(), bitmapInfo:CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.scaleBy(x:CGFloat(size)/128, y:CGFloat(size)/128)
    func box(_ x:CGFloat, _ y:CGFloat, _ w:CGFloat, _ h:CGFloat, _ r:CGFloat, _ color:CGColor) {
        ctx.setFillColor(color)
        ctx.addPath(CGPath(roundedRect:CGRect(x:x,y:y,width:w,height:h),cornerWidth:r,cornerHeight:r,transform:nil))
        ctx.fillPath()
    }
    func tail(_ points:[CGPoint], _ color:CGColor) {
        ctx.setFillColor(color); ctx.beginPath(); ctx.addLines(between:points); ctx.closePath(); ctx.fillPath()
    }
    let dark = CGColor(red:0.09,green:0.25,blue:0.21,alpha:1)
    let green = CGColor(red:0.55,green:0.78,blue:0.61,alpha:1)
    let pale = CGColor(red:0.9,green:0.96,blue:0.87,alpha:1)
    box(6,6,116,116,27,dark)
    box(48,38,53,38,13,green)
    tail([CGPoint(x:80,y:40),CGPoint(x:94,y:31),CGPoint(x:92,y:44)],green)
    box(25,56,60,41,14,pale)
    tail([CGPoint(x:33,y:62),CGPoint(x:32,y:47),CGPoint(x:50,y:59)],pale)
    box(38,77,34,4,2,dark); box(38,67,22,4,2,dark)
    let dest = CGImageDestinationCreateWithURL(output.appendingPathComponent("\(size).png") as CFURL,
                                               UTType.png.identifier as CFString,1,nil)!
    CGImageDestinationAddImage(dest,ctx.makeImage()!,nil)
    precondition(CGImageDestinationFinalize(dest))
}
