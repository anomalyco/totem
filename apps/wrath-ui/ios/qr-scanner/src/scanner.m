#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>

typedef void (*WrathQrCallback)(void *ctx, const char *value, const char *error);

static BOOL gWrathQrActive = NO;

static void wrath_deliver_on_main(void *ctx, WrathQrCallback cb, NSString *value, NSString *error) {
    NSString *valCopy = [value copy];
    NSString *errCopy = [error copy];
    void (^run)(void) = ^{
        gWrathQrActive = NO;
        if (cb) {
            cb(ctx, valCopy ? valCopy.UTF8String : NULL, errCopy ? errCopy.UTF8String : NULL);
        }
    };
    if ([NSThread isMainThread]) {
        run();
    } else {
        dispatch_async(dispatch_get_main_queue(), run);
    }
}

static UIViewController *wrath_top_view_controller(void) {
    UIWindow *keyWindow = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        if (ws.activationState != UISceneActivationStateForegroundActive &&
            ws.activationState != UISceneActivationStateForegroundInactive) {
            continue;
        }
        for (UIWindow *w in ws.windows) {
            if (w.isKeyWindow) {
                keyWindow = w;
                break;
            }
        }
        if (!keyWindow) {
            keyWindow = ws.windows.firstObject;
        }
        if (keyWindow) {
            break;
        }
    }
    UIViewController *vc = keyWindow.rootViewController;
    while (vc.presentedViewController && !vc.presentedViewController.isBeingDismissed) {
        vc = vc.presentedViewController;
    }
    if (!vc || vc.isBeingDismissed || vc.isBeingPresented) {
        return nil;
    }
    return vc;
}

@interface WrathQrScannerController : UIViewController <AVCaptureMetadataOutputObjectsDelegate>
@property (nonatomic, assign) void *callbackCtx;
@property (nonatomic, assign) WrathQrCallback callback;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, strong) AVCaptureSession *session;
@property (nonatomic, strong) AVCaptureMetadataOutput *output;
@property (nonatomic, strong) AVCaptureVideoPreviewLayer *previewLayer;
@property (nonatomic, strong) dispatch_queue_t sessionQueue;
@end

@implementation WrathQrScannerController

- (instancetype)initWithSession:(AVCaptureSession *)session
                         output:(AVCaptureMetadataOutput *)output
                            ctx:(void *)ctx
                       callback:(WrathQrCallback)cb {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        _session = session;
        _output = output;
        _callbackCtx = ctx;
        _callback = cb;
        _sessionQueue = dispatch_queue_create("anomaly.wrath.qr.session", DISPATCH_QUEUE_SERIAL);
        self.modalPresentationStyle = UIModalPresentationFullScreen;
    }
    return self;
}

- (void)dealloc {
    if (!_finished) {
        _finished = YES;
        [_output setMetadataObjectsDelegate:nil queue:NULL];
        AVCaptureSession *session = _session;
        dispatch_queue_t q = _sessionQueue;
        if (session && q) {
            dispatch_async(q, ^{
                if (session.isRunning) {
                    [session stopRunning];
                }
            });
        }
        void *ctx = _callbackCtx;
        WrathQrCallback cb = _callback;
        _callbackCtx = NULL;
        _callback = NULL;
        wrath_deliver_on_main(ctx, cb, nil, nil);
    }
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UIStatusBarStyleLightContent;
}

- (void)finishWithValue:(NSString *)value error:(NSString *)error dismiss:(BOOL)shouldDismiss {
    if (self.finished) {
        return;
    }
    self.finished = YES;
    [self.output setMetadataObjectsDelegate:nil queue:NULL];
    self.output = nil;

    AVCaptureSession *session = self.session;
    self.session = nil;
    AVCaptureVideoPreviewLayer *preview = self.previewLayer;
    self.previewLayer = nil;
    if (session) {
        dispatch_async(self.sessionQueue, ^{
            if (session.isRunning) {
                [session stopRunning];
            }
        });
    }

    void *ctx = self.callbackCtx;
    WrathQrCallback cb = self.callback;
    self.callbackCtx = NULL;
    self.callback = NULL;

    if (shouldDismiss && self.presentingViewController && !self.isBeingDismissed) {
        [self dismissViewControllerAnimated:YES completion:^{
            preview.session = nil;
            wrath_deliver_on_main(ctx, cb, value, error);
        }];
    } else {
        preview.session = nil;
        wrath_deliver_on_main(ctx, cb, value, error);
    }
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    [self.output setMetadataObjectsDelegate:self queue:dispatch_get_main_queue()];

    AVCaptureVideoPreviewLayer *preview = [AVCaptureVideoPreviewLayer layerWithSession:self.session];
    preview.videoGravity = AVLayerVideoGravityResizeAspectFill;
    preview.frame = self.view.bounds;
    [self.view.layer addSublayer:preview];
    self.previewLayer = preview;

    UIView *reticle = [[UIView alloc] init];
    reticle.translatesAutoresizingMaskIntoConstraints = NO;
    reticle.userInteractionEnabled = NO;
    reticle.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.9].CGColor;
    reticle.layer.borderWidth = 2.5;
    reticle.layer.cornerRadius = 18.0;
    [self.view addSubview:reticle];

    UILabel *hint = [[UILabel alloc] init];
    hint.translatesAutoresizingMaskIntoConstraints = NO;
    hint.text = @"Point at your Wrath sign-in QR code";
    hint.textColor = UIColor.whiteColor;
    hint.font = [UIFont systemFontOfSize:15.0 weight:UIFontWeightMedium];
    hint.textAlignment = NSTextAlignmentCenter;
    hint.numberOfLines = 2;
    hint.layer.shadowColor = UIColor.blackColor.CGColor;
    hint.layer.shadowOpacity = 0.7;
    hint.layer.shadowRadius = 4.0;
    hint.layer.shadowOffset = CGSizeMake(0, 1);
    [self.view addSubview:hint];

    UIButtonConfiguration *cfg = [UIButtonConfiguration plainButtonConfiguration];
    cfg.contentInsets = NSDirectionalEdgeInsetsMake(8.0, 16.0, 8.0, 16.0);
    cfg.baseForegroundColor = UIColor.whiteColor;
    cfg.background.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.55];
    cfg.background.cornerRadius = 18.0;
    cfg.attributedTitle = [[NSAttributedString alloc]
        initWithString:@"Cancel"
            attributes:@{NSFontAttributeName: [UIFont systemFontOfSize:16.0 weight:UIFontWeightSemibold]}];
    UIButton *cancel = [UIButton buttonWithConfiguration:cfg primaryAction:nil];
    cancel.translatesAutoresizingMaskIntoConstraints = NO;
    [cancel addTarget:self action:@selector(onCancel) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:cancel];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [reticle.centerXAnchor constraintEqualToAnchor:safe.centerXAnchor],
        [reticle.centerYAnchor constraintEqualToAnchor:safe.centerYAnchor constant:-16.0],
        [reticle.widthAnchor constraintEqualToConstant:248.0],
        [reticle.heightAnchor constraintEqualToConstant:248.0],

        [hint.topAnchor constraintEqualToAnchor:reticle.bottomAnchor constant:24.0],
        [hint.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:28.0],
        [hint.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-28.0],

        [cancel.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12.0],
        [cancel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16.0],
        [cancel.heightAnchor constraintGreaterThanOrEqualToConstant:36.0],
    ]];

    AVCaptureSession *session = self.session;
    dispatch_async(self.sessionQueue, ^{
        [session startRunning];
    });
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    self.previewLayer.frame = self.view.bounds;
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    BOOL gone = self.isMovingFromParentViewController ||
                self.isBeingDismissed ||
                self.presentingViewController == nil;
    if (gone && !self.finished) {
        [self finishWithValue:nil error:nil dismiss:NO];
    }
}

- (void)onCancel {
    [self finishWithValue:nil error:nil dismiss:YES];
}

- (void)captureOutput:(AVCaptureOutput *)output
didOutputMetadataObjects:(NSArray<__kindof AVMetadataObject *> *)metadataObjects
       fromConnection:(AVCaptureConnection *)connection {
    (void)output;
    (void)connection;
    if (self.finished) {
        return;
    }
    for (AVMetadataObject *obj in metadataObjects) {
        if (![obj isKindOfClass:[AVMetadataMachineReadableCodeObject class]]) {
            continue;
        }
        AVMetadataMachineReadableCodeObject *code = (AVMetadataMachineReadableCodeObject *)obj;
        if (![code.type isEqualToString:AVMetadataObjectTypeQRCode]) {
            continue;
        }
        NSString *text = code.stringValue;
        if (text.length == 0) {
            continue;
        }
        UIImpactFeedbackGenerator *haptic =
            [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
        [haptic impactOccurred];
        [self finishWithValue:text error:nil dismiss:YES];
        return;
    }
}

@end

static void wrath_present_scanner(void *ctx, WrathQrCallback cb) {
    UIViewController *top = wrath_top_view_controller();
    if (!top) {
        wrath_deliver_on_main(ctx, cb, nil, @"Could not open the scanner right now.");
        return;
    }

    AVCaptureDevice *device = [AVCaptureDevice defaultDeviceWithMediaType:AVMediaTypeVideo];
    if (!device) {
        wrath_deliver_on_main(ctx, cb, nil, @"No camera is available on this device.");
        return;
    }

    NSError *inputErr = nil;
    AVCaptureDeviceInput *input = [AVCaptureDeviceInput deviceInputWithDevice:device error:&inputErr];
    if (!input) {
        wrath_deliver_on_main(ctx, cb, nil, @"Could not open the camera.");
        return;
    }

    AVCaptureSession *session = [[AVCaptureSession alloc] init];
    [session beginConfiguration];
    session.sessionPreset = AVCaptureSessionPresetHigh;
    if (![session canAddInput:input]) {
        [session commitConfiguration];
        wrath_deliver_on_main(ctx, cb, nil, @"Could not open the camera.");
        return;
    }
    [session addInput:input];

    AVCaptureMetadataOutput *output = [[AVCaptureMetadataOutput alloc] init];
    if (![session canAddOutput:output]) {
        [session commitConfiguration];
        wrath_deliver_on_main(ctx, cb, nil, @"Could not start QR scanning.");
        return;
    }
    [session addOutput:output];
    if (![output.availableMetadataObjectTypes containsObject:AVMetadataObjectTypeQRCode]) {
        [session commitConfiguration];
        wrath_deliver_on_main(ctx, cb, nil, @"QR scanning is not supported on this camera.");
        return;
    }
    output.metadataObjectTypes = @[AVMetadataObjectTypeQRCode];
    [session commitConfiguration];

    WrathQrScannerController *scanner =
        [[WrathQrScannerController alloc] initWithSession:session output:output ctx:ctx callback:cb];
    __weak WrathQrScannerController *weakScanner = scanner;
    [top presentViewController:scanner animated:YES completion:^{
        WrathQrScannerController *strong = weakScanner;
        if (strong && !strong.finished && strong.presentingViewController == nil) {
            [strong finishWithValue:nil error:nil dismiss:NO];
        }
    }];
}

void wrath_ios_scan_qr(void *ctx, WrathQrCallback cb) {
    if (!cb) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gWrathQrActive) {
            cb(ctx, NULL, NULL);
            return;
        }
        gWrathQrActive = YES;
        AVAuthorizationStatus status =
            [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeVideo];
        switch (status) {
            case AVAuthorizationStatusAuthorized:
                wrath_present_scanner(ctx, cb);
                break;
            case AVAuthorizationStatusNotDetermined:
                [AVCaptureDevice requestAccessForMediaType:AVMediaTypeVideo
                                         completionHandler:^(BOOL granted) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (granted) {
                            wrath_present_scanner(ctx, cb);
                        } else {
                            wrath_deliver_on_main(ctx, cb, nil, @"Camera access is turned off. Allow Camera for Wrath in Settings.");
                        }
                    });
                }];
                break;
            case AVAuthorizationStatusDenied:
            case AVAuthorizationStatusRestricted:
            default:
                wrath_deliver_on_main(ctx, cb, nil, @"Camera access is turned off. Allow Camera for Wrath in Settings.");
                break;
        }
    });
}
