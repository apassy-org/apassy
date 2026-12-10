#if DEBUG
import ApassyMacKit
import SwiftUI

private struct ToolsPreview: View {
    let variant: FakeTransport.ToolsPreview
    @State private var models: (ToolsModel, SettingsModel)?

    var body: some View {
        Group {
            if let models {
                ToolsRoot().environment(models.0).environment(models.1)
            } else {
                ProgressView()
            }
        }
        .frame(width: 620, height: 680)
        .task {
            let fake = FakeTransport(state: .unlocked)
            await fake.configureToolsPreview(variant)
            let core = MacCore(transport: fake)
            let settings = SettingsModel(core: core)
            await settings.show()
            models = (ToolsModel(core: core), settings)
        }
    }
}

private struct ToolsPreviewPicker: View {
    @State private var variant: FakeTransport.ToolsPreview = .available

    var body: some View {
        VStack {
            Picker("State", selection: $variant) {
                ForEach(FakeTransport.ToolsPreview.allCases, id: \.self) { variant in
                    Text(variant.rawValue.capitalized).tag(variant)
                }
            }
            .pickerStyle(.segmented)
            .padding()
            ToolsPreview(variant: variant).id(variant)
        }
    }
}

#Preview("Tools · light") {
    ToolsPreviewPicker().preferredColorScheme(.light)
}

#Preview("Tools · dark") {
    ToolsPreviewPicker().preferredColorScheme(.dark)
}
#endif
