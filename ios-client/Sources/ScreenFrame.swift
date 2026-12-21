import Foundation

enum ScreenFrameError: LocalizedError {
    case invalidDimensions
    case invalidJPEG

    var errorDescription: String? {
        switch self {
        case .invalidDimensions:
            return "Dimensions de capture d'écran invalides."
        case .invalidJPEG:
            return "Image JPEG de l'écran invalide."
        }
    }
}

struct RelayScreenFrame {
    let width: Int
    let height: Int
    let jpegData: Data

    init(payload: Data) throws {
        guard payload.count >= 8 else {
            throw ScreenFrameError.invalidJPEG
        }

        let width = Int(payload[0]) << 8 | Int(payload[1])
        let height = Int(payload[2]) << 8 | Int(payload[3])
        guard width > 0, height > 0,
              width <= 8192, height <= 8192,
              width * height <= 16_777_216 else {
            throw ScreenFrameError.invalidDimensions
        }

        let jpeg = Data(payload.dropFirst(4))
        guard jpeg.count >= 4,
              jpeg.count <= 262_098,
              jpeg[0] == 0xff, jpeg[1] == 0xd8,
              jpeg[jpeg.count - 2] == 0xff, jpeg[jpeg.count - 1] == 0xd9 else {
            throw ScreenFrameError.invalidJPEG
        }

        self.width = width
        self.height = height
        self.jpegData = jpeg
    }
}
